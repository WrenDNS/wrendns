// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-910, API-901, NFR-008 (T43.7; ADR-1124 point 20, design 8.4) — updates from the UI against a
// mocked update API (`page.route`): Update cluster (or this node) on Settings → System, the Cluster
// page's banner and Update column, the dialog with the plan, the proof at the click (password, the
// authenticator code, a fresh sign-in at the identity provider for an OIDC admin and its return page),
// the progress per node, the stopped view with Retry, Continue without this node and Cancel, the newer
// build after `index_moved`, the steps by hand for nodes the UI does not update, who sees what, and the
// lazy chunk with its WCAG checks and the size budget. The sign-ins are real (the e2e server); every
// update route is mocked, so nothing here depends on a helper, a release index or a second node. The
// sentences come from the glossary's `update-codes` topic, which the e2e server serves. It runs after
// 1-ui.spec.ts (which creates the admin), or creates the admin itself when run alone.
import { expect, test, type Browser, type BrowserContext, type Page, type Route } from '@playwright/test';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { E2E_ROOT } from './ports';

test.describe.configure({ mode: 'serial' });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const OPERATOR = { user: 'upd-operator', pass: 'operator long password' };
const VIEWER = { user: 'upd-viewer', pass: 'viewer long password' };

type State = Awaited<ReturnType<BrowserContext['storageState']>>;
const states: Record<'admin' | 'operator' | 'viewer', State> = {} as never;

async function signIn(browser: Browser, who: { user: string; pass: string }): Promise<State> {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await page.goto('/');
  const welcome = page.getByRole('heading', { name: 'Welcome to WrenDNS' });
  await expect(welcome.or(page.getByRole('heading', { name: 'Sign in' }))).toBeVisible({ timeout: 30_000 });
  if (await welcome.isVisible()) {
    const token = readFileSync(resolve(E2E_ROOT, 'data/setup-token'), 'utf8').trim();
    await page.getByLabel('Setup token').fill(token);
    await page.getByLabel('Admin username').fill(ADMIN.user);
    await page.getByLabel('Password (at least 10 characters)').fill(ADMIN.pass);
    await page.getByLabel('Repeat password').fill(ADMIN.pass);
    await page.getByRole('button', { name: 'Create admin and sign in' }).click();
  } else {
    await page.getByLabel('Username', { exact: true }).fill(who.user);
    await page.getByLabel('Password', { exact: true }).fill(who.pass);
    await page.getByRole('button', { name: 'Sign in' }).click();
  }
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });
  const s = await ctx.storageState();
  await ctx.close();
  return s;
}

test.beforeAll(async ({ browser }) => {
  states.admin = await signIn(browser, ADMIN);
  const ctx = await browser.newContext({ storageState: states.admin });
  const csrf = (await (await ctx.request.get('/api/v1/auth/status')).json()).csrfToken as string;
  for (const [who, role] of [
    [OPERATOR, 'operator'],
    [VIEWER, 'viewer'],
  ] as const) {
    const made = await ctx.request.post('/api/v1/users', { headers: { 'x-csrf-token': csrf }, data: { username: who.user, password: who.pass, role } });
    expect([200, 201, 409]).toContain(made.status());
  }
  await ctx.close();
  states.operator = await signIn(browser, OPERATOR);
  states.viewer = await signIn(browser, VIEWER);
});

// ---- The fixtures: members, a plan, a rollout.

type Json = Record<string, unknown>;
const member = (node: string, o: Json = {}): Json => ({
  node,
  site: node,
  version: '1.3.2',
  channel: 'stable',
  connected: true,
  ready: true,
  maintenance: false,
  thisNode: false,
  installType: 'native',
  helper: 'present',
  offBy: [],
  ...o,
});
const AVAILABLE = { version: '1.4.0', channel: 'stable', commit: 'abc1234', date: '2026-11-28', notesUrl: 'https://example.com/notes/1.4.0' };
const cluster4 = (): Json => ({
  node: 'pi-a',
  primary: 'pi-d',
  available: AVAILABLE,
  nodes: [member('pi-a', { thisNode: true }), member('pi-b'), member('pi-c', { installType: 'container' }), member('pi-d', { version: '1.4.0' })],
  rollout: null,
});
const plan = (o: Json = {}): Json => ({
  planId: 'p1-abc-def',
  primary: 'pi-d',
  targetVersion: '1.4.0',
  targetCommit: 'abc1234',
  channel: 'stable',
  date: '2026-11-28',
  notesUrl: 'https://example.com/notes/1.4.0',
  dnsGap: false,
  blockers: [],
  steps: [
    { node: 'pi-a', kind: 'canary', from: '1.3.2', inPlace: false },
    { node: 'pi-b', kind: 'replica', from: '1.3.1', inPlace: false },
    { node: 'pi-d', kind: 'primary', from: '1.3.2', inPlace: false },
  ],
  skipped: [
    { node: 'pi-c', kind: 'replica', reason: 'container', warning: false },
    { node: 'pi-e', kind: 'replica', reason: 'offline', warning: true },
    { node: 'pi-f', kind: 'replica', reason: 'maintenance', warning: true },
  ],
  ...o,
});
const rollout = (o: Json = {}): Json => ({
  id: 'r1',
  state: 'running',
  targetVersion: '1.4.0',
  targetCommit: 'abc1234',
  channel: 'stable',
  by: 'admin',
  entryNode: 'pi-a',
  bakeSecs: 300,
  current: 1,
  startedUnixSeconds: Math.floor(Date.now() / 1000) - 600,
  advancedUnixSeconds: Math.floor(Date.now() / 1000) - 30,
  steps: [],
  ...o,
});
const problem = (status: number, code: string, reason?: string) => ({
  status,
  contentType: 'application/problem+json',
  body: JSON.stringify({ type: 'about:blank', title: code, status, code, reason, detail: `${code} (mocked)` }),
});

/** The mocked update API and what the page sent to it. */
type Mock = {
  overview: Json;
  /** `GET /api/v1/updates` fails (500) while set. */
  overviewFails: boolean;
  plan: Json;
  me: Json;
  /** The answer to a start, Retry, Continue or a code: a rollout (202) or a problem. */
  answer: () => { status: number; contentType?: string; body: string };
  /** The answer to `proof/oidc`; `null`: the e2e server's own route answers. */
  oidc: (() => { status: number; contentType?: string; body: string }) | null;
  cluster: Json | null;
  sent: { path: string; body: Json }[];
  plans: number;
};

async function open(browser: Browser, who: keyof typeof states, m: Partial<Mock> = {}): Promise<{ page: Page; m: Mock; problems: string[] }> {
  const ctx = await browser.newContext({ storageState: states[who] });
  const page = await ctx.newPage();
  const problems: string[] = [];
  page.on('pageerror', (e) => problems.push(`page error: ${e.message}`));
  const mock: Mock = {
    overview: cluster4(),
    overviewFails: false,
    plan: plan(),
    me: {},
    answer: () => ({ status: 202, contentType: 'application/json', body: JSON.stringify(rollout({ steps: [{ number: 1, node: 'pi-a', state: 'waiting', primary: false }] })) }),
    oidc: () => ({ status: 200, contentType: 'application/json', body: JSON.stringify({ authorizeUrl: 'https://idp.example.test/authorize?state=upd_x' }) }),
    cluster: null,
    sent: [],
    plans: 0,
    ...m,
  };
  await page.route('**/api/v1/auth/status', async (route) => {
    const r = await route.fetch();
    const json = await r.json();
    if (json.user) json.user = { ...json.user, ...mock.me };
    await route.fulfill({ response: r, json });
  });
  await page.route('**/api/v1/updates', (route) => (mock.overviewFails ? route.fulfill(problem(500, 'internal')) : route.fulfill({ json: mock.overview })));
  await page.route('**/api/v1/updates/plan', (route) => {
    mock.plans += 1;
    return route.fulfill({ json: mock.plan });
  });
  const record = async (route: Route) => {
    const req = route.request();
    mock.sent.push({ path: new URL(req.url()).pathname.replace('/api/v1/updates', ''), body: req.postDataJSON() ?? {} });
    const path = new URL(req.url()).pathname;
    if (path.endsWith('/proof/oidc')) {
      if (!mock.oidc) return route.fallback();
      return route.fulfill(mock.oidc());
    }
    await route.fulfill(mock.answer());
  };
  await page.route(/\/api\/v1\/updates\/(rollout(\/cancel|\/nodes\/[^/]+\/(retry|skip))?|proof\/(oidc|code))$/, record);
  await page.route('**/api/v1/cluster', async (route) => {
    if (!mock.cluster) return route.fallback();
    return route.fulfill({ json: mock.cluster });
  });
  return { page, m: mock, problems };
}

const sentTo = (m: Mock, path: string) => m.sent.filter((s) => s.path === path);

/** Settings → System, then the dialog through Update cluster (or this node). */
async function dialogFromSettings(page: Page, label = 'Update cluster') {
  await page.goto('/#/settings?tab=system');
  const button = page.getByTestId('update-open');
  await expect(button).toHaveText(label, { timeout: 30_000 });
  await button.click();
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByTestId('update-plan')).toBeVisible();
  return dialog;
}

// ---- (1) to (5): the plan and the proof.

test('api_910 update dialog shows the plan', async ({ browser }) => {
  const { page, m, problems } = await open(browser, 'admin');
  const dialog = await dialogFromSettings(page);
  await expect(dialog).toHaveAttribute('aria-label', 'Update the cluster');
  // From and to per node, the notes link and the index's date.
  const steps = dialog.getByTestId('update-step');
  await expect(steps).toHaveCount(3);
  await expect(steps.nth(1).getByTestId('update-step-versions')).toHaveText('1.3.1 → 1.4.0');
  await expect(dialog.getByRole('link', { name: 'Release notes' })).toHaveAttribute('href', 'https://example.com/notes/1.4.0');
  await expect(dialog.getByTestId('update-plan-date')).toHaveText('2026-11-28');
  // The order, the primary last, handing over first.
  await expect(steps.last()).toHaveAttribute('data-kind', 'primary');
  await expect(steps.last().getByTestId('update-step-primary')).toContainText('hands over its role first');
  // The nodes not updated with their step; offline and maintenance as warnings.
  const skip = dialog.getByTestId('update-skip');
  await expect(skip).toHaveCount(1);
  await expect(skip).toContainText('a container: pull the new image');
  await expect(skip.getByTestId('update-skip-cmd')).toContainText('docker compose pull && docker compose up -d');
  const warnings = dialog.getByTestId('update-warning');
  await expect(warnings).toHaveCount(2);
  await expect(warnings.first()).toContainText('pi-e is offline: the update pauses for it, then goes on without it');
  await expect(warnings.last()).toContainText('in maintenance');
  await expect(dialog.getByTestId('update-blockers')).toHaveCount(0);
  await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).toHaveCount(0);

  // A blocker (too few nodes) disables the start and says why; a two-node primary updates in place.
  m.plan = plan({
    blockers: ['too_few_nodes'],
    steps: [
      { node: 'pi-a', kind: 'replica', from: '1.3.2', inPlace: false },
      { node: 'pi-d', kind: 'primary', from: '1.3.2', inPlace: true },
    ],
  });
  await page.getByTestId('update-open').click();
  const again = page.getByRole('dialog');
  await expect(again.getByTestId('update-blocker')).toHaveAttribute('data-reason', 'too_few_nodes');
  await expect(again.getByTestId('update-blocker')).toContainText('a voter majority and another DNS node must remain');
  await expect(again.getByTestId('update-step').last()).toContainText('updates in place: writes pause for about a minute');
  await again.getByTestId('update-password').fill(ADMIN.pass);
  await expect(again.getByTestId('update-proof-go')).toBeDisabled();
  expect(sentTo(m, '/rollout')).toEqual([]);
  expect(problems).toEqual([]);
  await page.context().close();
});

test('api_910 start asks for the password', async ({ browser }) => {
  let answers = 0;
  const { page, m, problems } = await open(browser, 'admin', {
    me: { totpEnabled: false },
    answer: () => {
      answers += 1;
      return answers === 1
        ? problem(403, 'reauth_failed', 'wrong_password')
        : { status: 202, contentType: 'application/json', body: JSON.stringify(rollout({ steps: [{ number: 1, node: 'pi-a', state: 'waiting', primary: false }] })) };
    },
  });
  const dialog = await dialogFromSettings(page);
  // No start request before the password, and no way to send one.
  const go = dialog.getByTestId('update-proof-go');
  await expect(go).toHaveText('Start update');
  await expect(go).toBeDisabled();
  expect(m.sent).toEqual([]);
  // A password-only account sees the warning line; there is no code field.
  await expect(dialog.getByTestId('update-password-only')).toContainText('A password alone can be kept by a node that is compromised');
  await expect(dialog.getByTestId('update-code')).toHaveCount(0);
  // A wrong password keeps the dialog, says so, and clears the field.
  await dialog.getByTestId('update-bake').fill('10');
  await dialog.getByTestId('update-reason').fill('monthly update');
  await dialog.getByTestId('update-password').fill('not my password');
  await go.click();
  await expect(dialog.getByTestId('update-error')).toContainText('That password is not right');
  await expect(dialog.getByTestId('update-plan')).toBeVisible();
  await expect(dialog.getByTestId('update-password')).toHaveValue('');
  // The request carried the password, the plan, the bake and the reason.
  expect(sentTo(m, '/rollout')[0].body).toEqual({ planId: 'p1-abc-def', bakeSecs: 600, reason: 'monthly update', password: 'not my password' });
  // The right one starts it, and the progress follows.
  await dialog.getByTestId('update-password').fill(ADMIN.pass);
  await go.click();
  await expect(page.getByRole('dialog').getByTestId('update-progress')).toBeVisible();
  expect(sentTo(m, '/rollout')[1].body.password).toBe(ADMIN.pass);
  expect(problems).toEqual([]);
  await page.context().close();
});

// REQ: API-910 (#339) - a replica's start is forwarded to the primary, and its status carries the rollout
// only with the next heartbeat. The progress view shows the start's rollout meanwhile, not "No update
// is under way".
test('api_910 a start from a replica shows its rollout before the status carries it', async ({ browser }) => {
  const { page, m, problems } = await open(browser, 'admin', {
    me: { totpEnabled: false },
    overview: cluster4(),
  });
  const dialog = await dialogFromSettings(page);
  await dialog.getByTestId('update-bake').fill('10');
  await dialog.getByTestId('update-reason').fill('monthly update');
  await dialog.getByTestId('update-password').fill(ADMIN.pass);
  await dialog.getByTestId('update-proof-go').click();
  const view = page.getByRole('dialog').getByTestId('update-progress');
  await expect(view).toBeVisible();
  await expect(view.getByTestId('update-rollout-state')).toHaveText('running');
  await expect(view).not.toContainText('No update is under way');
  expect(sentTo(m, '/rollout')).toHaveLength(1);
  expect(problems).toEqual([]);
  await page.context().close();
});

// REQ: API-910 (#339) - a rollout that starts and finishes between two reads, and that the status then
// drops, does not stay "under way": every node runs the target, so the stand-in is let go.
test('api_910 a rollout that finished between two reads is not shown as under way', async ({ browser }) => {
  const { page, m, problems } = await open(browser, 'admin', {
    me: { totpEnabled: false },
    overview: cluster4(),
  });
  const dialog = await dialogFromSettings(page);
  await dialog.getByTestId('update-bake').fill('10');
  await dialog.getByTestId('update-reason').fill('monthly update');
  await dialog.getByTestId('update-password').fill(ADMIN.pass);
  await dialog.getByTestId('update-proof-go').click();
  const view = page.getByRole('dialog').getByTestId('update-progress');
  await expect(view.getByTestId('update-rollout-state')).toHaveText('running');
  // It finished: every node runs the target and the status no longer carries the rollout.
  const done = cluster4();
  done.nodes = (done.nodes as Json[]).map((n) => ({ ...n, version: '1.4.0' }));
  m.overview = done;
  await expect(view).toContainText('No update is under way', { timeout: 15_000 });
  expect(problems).toEqual([]);
  await page.context().close();
});

test('api_910 totp admin enters the code', async ({ browser }) => {
  const { page, m } = await open(browser, 'admin', { me: { totpEnabled: true } });
  const dialog = await dialogFromSettings(page);
  await expect(dialog.getByTestId('update-password-only')).toHaveCount(0);
  const code = dialog.getByTestId('update-code');
  await expect(code).toBeVisible();
  await expect(code).toHaveAccessibleName('Authenticator code');
  await dialog.getByTestId('update-password').fill(ADMIN.pass);
  // The code is needed too.
  await expect(dialog.getByTestId('update-proof-go')).toBeDisabled();
  await code.fill('123456');
  await dialog.getByTestId('update-proof-go').click();
  await expect(page.getByRole('dialog').getByTestId('update-progress')).toBeVisible();
  const body = sentTo(m, '/rollout')[0].body;
  expect([body.password, body.totp]).toEqual([ADMIN.pass, '123456']);
  await page.context().close();
});

test('api_910 oidc admin signs in again', async ({ browser }) => {
  const { page, m, problems } = await open(browser, 'admin', { me: { oidcProvider: 'corp-sso', totpEnabled: false } });
  // The provider: a page that sends the browser back to the entry node's Cluster page with the outcome.
  let idp = '';
  await page.route('https://idp.example.test/**', async (route) => {
    idp = route.request().url();
    const back = new URL('/#/cluster?update=done&op=start', page.url()).toString();
    await route.fulfill({ status: 302, headers: { location: back } });
  });
  const dialog = await dialogFromSettings(page);
  // No password field: the button sends the admin to the provider.
  await expect(dialog.getByTestId('update-password')).toHaveCount(0);
  await expect(dialog.getByTestId('update-proof')).toContainText('corp-sso');
  // The primary started it: the status the return page reads reports the rollout.
  m.overview = { ...cluster4(), rollout: rollout({ steps: [{ number: 1, node: 'pi-a', state: 'waiting', primary: false }] }) };
  await dialog.getByTestId('update-oidc').click();
  // The return page shows the outcome the cluster reports.
  await expect(page.getByTestId('update-return-done')).toContainText('The cluster reports an update to 1.4.0, running, started by', { timeout: 15_000 });
  expect(idp).toContain('https://idp.example.test/authorize');
  expect(sentTo(m, '/proof/oidc')[0].body).toEqual({ operation: 'start', planId: 'p1-abc-def', bakeSecs: 300 });
  // The outcome is taken out of the address.
  expect(page.url()).not.toContain('update=');
  await page.getByTestId('update-return-progress').click();
  await expect(page.getByRole('dialog').getByTestId('update-progress')).toBeVisible();

  // The provider gave no sign-in time: the page asks for the code and sends it with the one-use handle.
  await page.goto('about:blank');
  await page.goto('/#/cluster?update=code&op=retry&node=pi-b&proof=h-123');
  await expect(page.getByTestId('update-return-code')).toContainText('before it performs the operation you began');
  await expect(page.getByTestId('update-return')).not.toContainText('pi-b');
  expect(page.url()).not.toContain('h-123');
  await page.getByTestId('update-return-totp').fill('654321');
  await page.getByTestId('update-return-send').click();
  await expect(page.getByRole('dialog').getByTestId('update-progress')).toBeVisible();
  expect(sentTo(m, '/proof/code')[0].body).toEqual({ proof: 'h-123', totp: '654321' });

  // local_factor_required is said in words, and so is a stale sign-in.
  await page.goto('about:blank');
  await page.goto('/#/cluster?update=failed&code=local_factor_required');
  await expect(page.getByTestId('update-return-failed')).toContainText('add an authenticator to your WrenDNS account to update from here');
  await page.goto('about:blank');
  await page.goto('/#/cluster?update=failed&code=reauth_failed&reason=stale_sign_in');
  await expect(page.getByTestId('update-return-failed')).toContainText('did not report a fresh sign-in');

  // A refusal of the begin is said in the glossary's words.
  await page.keyboard.press('Escape');
  m.overview = cluster4();
  m.oidc = () => problem(403, 'reauth_failed', 'provider_unknown');
  const again = await dialogFromSettings(page);
  await again.getByTestId('update-oidc').click();
  await expect(again.getByTestId('update-error')).toContainText('does not know this sign-in provider');
  expect(problems).toEqual([]);
  await page.context().close();
});

// REQ: API-910 (T43.6 criterion 4, ADR-1125 point 27) — the button reaches the e2e server's own
// `POST /api/v1/updates/proof/oidc` (not mocked): the route exists, checks the session and the body,
// and answers in words; for this local account (shown as an OIDC one by the mocked status) it is
// "give the password", never the old "can't check a single sign-on proof yet".
test('api_910 the oidc button reaches the real proof route', async ({ browser }) => {
  const { page, m, problems } = await open(browser, 'admin', { me: { oidcProvider: 'corp-sso', totpEnabled: false }, oidc: null });
  const dialog = await dialogFromSettings(page);
  const answered = page.waitForResponse((r) => r.url().endsWith('/api/v1/updates/proof/oidc'));
  await dialog.getByTestId('update-oidc').click();
  const r = await answered;
  expect(r.status()).toBe(403);
  expect((await r.json()).code).toBe('forbidden');
  await expect(dialog.getByTestId('update-error')).toContainText('password');
  await expect(dialog.getByTestId('update-error')).not.toContainText("can't check a single sign-on proof");
  expect(sentTo(m, '/proof/oidc')[0].body).toEqual({ operation: 'start', planId: 'p1-abc-def', bakeSecs: 300 });
  expect(problems).toEqual([]);
  await page.context().close();
});

// REQ: API-910 (ADR-1125 point 25a) — anyone can write a return link: the page states only what the
// cluster reports, and the main bundle takes the parameters (and a code wait's handle) out of the
// address whatever page or sign-in state the link lands on.
test('api_910 a crafted return link states nothing the cluster does not report', async ({ browser }) => {
  const { page, m, problems } = await open(browser, 'viewer');
  // No rollout under way: "done" does not claim a start, and a name the status does not list is not shown.
  await page.goto('/#/cluster?update=done&op=retry&node=mallory-node');
  await expect(page.getByTestId('update-return-none')).toContainText('The cluster reports no update under way', { timeout: 15_000 });
  await expect(page.getByTestId('update-return-done')).toHaveCount(0);
  await expect(page.getByTestId('update-return')).not.toContainText('mallory-node');
  expect(page.url()).not.toContain('update=');
  // A refusal code the glossary does not know is not echoed.
  await page.goto('about:blank');
  await page.goto('/#/cluster?update=failed&code=made_up_code&reason=made_up_reason');
  await expect(page.getByTestId('update-return-failed')).toContainText("The cluster's primary refused it.");
  await expect(page.getByTestId('update-return-failed')).not.toContainText('made up');
  // REQ: API-910 (ADR-1125 point 27) — nor a blocker reason it does not know.
  await page.goto('about:blank');
  await page.goto('/#/cluster?update=failed&code=update_blocked&reason=evil_reason_words');
  await expect(page.getByTestId('update-return-failed')).toContainText('The update is blocked now.');
  await expect(page.getByTestId('update-return-failed')).not.toContainText('evil');
  // A crafted link while a rollout is under way states what the status reports (who started it),
  // never an operation or a node from the address.
  m.overview = { ...cluster4(), rollout: rollout({ by: 'alice', steps: [{ number: 1, node: 'pi-a', state: 'waiting', primary: false }] }) };
  await page.goto('about:blank');
  await page.goto('/#/cluster?update=done&op=retry&node=pi-b');
  await expect(page.getByTestId('update-return-done')).toContainText('The cluster reports an update to 1.4.0, running, started by alice', { timeout: 15_000 });
  await expect(page.getByTestId('update-return')).not.toContainText('retry');
  await expect(page.getByTestId('update-return')).not.toContainText('pi-b');
  m.overview = cluster4();
  // On another page the handle leaves the address too, and no update view opens.
  await page.goto('about:blank');
  await page.goto('/#/queries?update=code&proof=h-elsewhere');
  await expect(page.getByRole('heading', { name: 'Query log' })).toBeVisible({ timeout: 15_000 });
  expect(page.url()).not.toContain('h-elsewhere');
  await expect(page.getByTestId('update-dialog')).toHaveCount(0);
  expect(m.sent).toEqual([]);
  expect(problems).toEqual([]);
  await page.context().close();

  // Signed out on return: the sign-in page shows, and the handle has already left the address.
  const ctx = await browser.newContext();
  const out = await ctx.newPage();
  await out.goto('/#/cluster?update=code&op=start&proof=h-signed-out');
  await expect(out.getByRole('heading', { name: 'Sign in' })).toBeVisible({ timeout: 30_000 });
  expect(out.url()).not.toContain('h-signed-out');
  await ctx.close();
});

// REQ: API-910 (ADR-1125 point 27) — a return page whose read of the update status fails says so,
// with a retry, and never reads it as "no update under way".
test('api_910 a failed status read on the return page offers a retry', async ({ browser }) => {
  const { page, m, problems } = await open(browser, 'admin', { overviewFails: true });
  await page.goto('/#/cluster?update=done&op=start');
  await expect(page.getByTestId('update-return-unread')).toContainText('could not be read', { timeout: 15_000 });
  await expect(page.getByTestId('update-return-none')).toHaveCount(0);
  await expect(page.getByTestId('update-return-done')).toHaveCount(0);
  m.overviewFails = false;
  m.overview = { ...cluster4(), rollout: rollout({ steps: [{ number: 1, node: 'pi-a', state: 'waiting', primary: false }] }) };
  await page.getByTestId('update-return-retry').click();
  await expect(page.getByTestId('update-return-done')).toContainText('The cluster reports an update to 1.4.0, running');
  await expect(page.getByTestId('update-return-unread')).toHaveCount(0);
  expect(problems).toEqual([]);
  await page.context().close();
});

test('api_910 single node acknowledges the dns gap', async ({ browser }) => {
  const { page, m } = await open(browser, 'admin', {
    me: { totpEnabled: false },
    overview: { node: 'local', available: AVAILABLE, nodes: [member('local', { thisNode: true, site: 'home-dns' })], rollout: null },
    plan: plan({ primary: 'local', dnsGap: true, steps: [{ node: 'local', kind: 'primary', from: '1.3.2', inPlace: true }], skipped: [] }),
  });
  const dialog = await dialogFromSettings(page, 'Update this node');
  await expect(dialog).toHaveAttribute('aria-label', 'Update this node');
  await expect(dialog.getByTestId('update-dns-gap')).toContainText('DNS stops on this node during its restart');
  await dialog.getByTestId('update-password').fill(ADMIN.pass);
  const go = dialog.getByTestId('update-proof-go');
  await expect(go).toBeDisabled();
  await dialog.getByTestId('update-dns-gap-ack').check();
  await expect(go).toBeEnabled();
  await go.click();
  await expect(page.getByRole('dialog').getByTestId('update-progress')).toBeVisible();
  expect(sentTo(m, '/rollout')[0].body.acknowledgeDnsGap).toBe(true);
  await page.context().close();
});

// ---- (6) to (9): the progress, the stopped view, the steps by hand, the newer build.

const job = (state: string) => ({ id: 'j', state, fromVersion: '1.3.2', toVersion: '1.4.0', startedUnixSeconds: 1 });
const STEPS: [string, Json, Json, string | RegExp][] = [
  ['n-wait', { state: 'waiting' }, {}, 'waiting'],
  ['n-hand', { state: 'handing_over', primary: true }, {}, 'handing over its primary role'],
  ['n-down', { state: 'ordered' }, { job: job('downloading') }, 'downloading'],
  ['n-check', { state: 'installing' }, { job: job('verifying') }, 'checking'],
  ['n-restart', { state: 'installing' }, { job: job('installing') }, 'restarting'],
  ['n-start', { state: 'installing' }, { job: job('waiting_ready') }, 'starting'],
  ['n-bake', { state: 'baking', bakeFromUnixSeconds: Math.floor(Date.now() / 1000) - 60 }, {}, /^baking, [34]:\d\d left$/],
  ['n-commit', { state: 'committing' }, {}, 'keeping the new version'],
  ['n-restoring', { state: 'restoring' }, {}, 'restoring the previous version'],
  ['n-updated', { state: 'updated' }, {}, 'updated'],
  ['n-failed', { state: 'failed', code: 'start_failed' }, {}, 'failed'],
  ['n-restored', { state: 'restored', code: 'guard_probe_failing' }, {}, 'restored'],
  ['n-rfailed', { state: 'restore_failed', code: 'restore_failed' }, {}, 'restore failed'],
  ['n-timed', { state: 'timed_out', code: 'timed_out' }, {}, 'timed out'],
  ['n-cancel', { state: 'cancelled' }, {}, 'cancelled'],
  ['n-skip', { state: 'skipped', code: 'offline' }, {}, 'skipped'],
];

test('api_910 progress per node', async ({ browser }) => {
  const steps = STEPS.map(([node, st], i) => ({ number: i + 1, node, primary: false, ...st }));
  const { page, problems } = await open(browser, 'admin', {
    overview: { node: 'n-wait', available: AVAILABLE, nodes: STEPS.map(([node, , n]) => member(node, n)), rollout: rollout({ steps }) },
  });
  await page.goto('/#/settings?tab=system');
  await page.getByTestId('update-progress-open').click();
  const view = page.getByRole('dialog').getByTestId('update-progress');
  await expect(view.getByTestId('update-rollout-state')).toHaveText('running');
  await expect(view.getByTestId('update-rollout-by')).toContainText('Started by admin on pi-a');
  for (const [node, , , word] of STEPS) {
    const row = view.locator(`[data-testid="update-progress-step"][data-node="${node}"]`);
    await expect(row.getByTestId('update-progress-word'), node).toHaveText(word);
  }
  // The why of a failure, a restore and a skip, in words.
  await expect(view.locator('[data-node="n-failed"]').getByTestId('update-progress-why')).toContainText("the new build didn't start");
  await expect(view.locator('[data-node="n-restored"]').getByTestId('update-progress-why')).toContainText('its listener probes failed');
  await expect(view.locator('[data-node="n-skip"]').getByTestId('update-progress-why')).toContainText('offline');
  // The bake's time left as a bar, beside the guard's readings when the node is in the cluster view.
  await expect(view.locator('[data-node="n-bake"]').getByRole('progressbar')).toBeVisible();
  expect(problems).toEqual([]);
  await page.context().close();
});

test('api_910 stopped rollout offers retry continue and cancel', async ({ browser }) => {
  const stopped = rollout({
    state: 'stopped',
    reason: 'step_failed',
    current: 2,
    steps: [
      { number: 1, node: 'pi-a', state: 'updated', primary: false },
      { number: 2, node: 'pi-b', state: 'restored', code: 'guard_probe_failing', primary: false },
      { number: 3, node: 'pi-c', state: 'waiting', primary: true },
    ],
  });
  const { page, m, problems } = await open(browser, 'admin', {
    me: { totpEnabled: false },
    overview: { node: 'pi-a', primary: 'pi-c', available: AVAILABLE, nodes: [member('pi-a', { version: '1.4.0', thisNode: true }), member('pi-b'), member('pi-c')], rollout: stopped },
  });
  await page.goto('/#/settings?tab=system');
  await expect(page.getByTestId('update-progress-open')).toHaveText('Review the stopped update');
  await page.getByTestId('update-progress-open').click();
  const view = page.getByRole('dialog').getByTestId('update-progress');
  const notice = view.getByTestId('update-stopped');
  // The restore reason, who runs what, the remaining nodes on the old version.
  await expect(notice).toContainText('Update stopped.');
  await expect(notice.getByTestId('update-stopped-why')).toHaveText('pi-b failed its check (its listener probes failed) and is back on 1.3.2.');
  await expect(notice.getByTestId('update-who-runs-what')).toContainText('pi-a runs 1.4.0; pi-b and pi-c still run 1.3.2.');
  await expect(notice).toContainText('Mixed versions are allowed while you decide.');
  const row = view.locator('[data-testid="update-progress-step"][data-node="pi-b"]');
  // Retry asks the proof again: nothing is sent before the password.
  await row.getByTestId('update-retry').click();
  const ask = row.getByTestId('update-ask');
  await expect(ask).toHaveAttribute('data-op', 'retry');
  await expect(ask.getByTestId('update-proof-go')).toHaveText('Retry pi-b');
  await expect(ask.getByTestId('update-proof-go')).toBeDisabled();
  expect(m.sent).toEqual([]);
  await ask.getByTestId('update-password').fill(ADMIN.pass);
  await ask.getByTestId('update-proof-go').click();
  await expect(view.getByTestId('update-done')).toHaveText('Retrying pi-b.');
  expect(sentTo(m, '/rollout/nodes/pi-b/retry')[0].body).toEqual({ password: ADMIN.pass });
  // Continue without this node asks the proof again too.
  await row.getByTestId('update-skip').click();
  await expect(row.getByTestId('update-ask')).toContainText('it keeps 1.3.2');
  await row.getByTestId('update-password').fill(ADMIN.pass);
  await row.getByTestId('update-proof-go').click();
  await expect(view.getByTestId('update-done')).toContainText('Going on without pi-b');
  expect(sentTo(m, '/rollout/nodes/pi-b/skip')[0].body).toEqual({ password: ADMIN.pass });
  // Cancel needs no proof.
  await view.getByTestId('update-cancel').click();
  await expect(view.getByTestId('update-done')).toContainText('Cancelled');
  expect(sentTo(m, '/rollout/cancel')).toHaveLength(1);
  expect(problems).toEqual([]);
  await page.context().close();
});

/** The plan with one skipped node of each manual kind, and the members behind it. */
function manualPlan(o: Json): Partial<Mock> {
  return {
    overview: { ...cluster4(), nodes: [member('pi-a', { thisNode: true }), member('pi-x', o)] },
    plan: plan({ skipped: [{ node: 'pi-x', kind: 'replica', reason: o.reason as string, warning: false }] }),
  };
}

test('api_910 missing helper shows the one-time command', async ({ browser }) => {
  const { page } = await open(browser, 'admin', manualPlan({ reason: 'helper_missing', helper: 'absent', channel: 'edge' }));
  const dialog = await dialogFromSettings(page);
  const skip = dialog.getByTestId('update-skip');
  await expect(skip).toContainText("the update helper isn't installed on it");
  await expect(skip.getByTestId('update-skip-how')).toContainText("This node can't install updates from here yet. Run this once on it: sudo wrendns self-update --channel edge --restart.");
  await expect(skip.getByTestId('update-skip-cmd')).toContainText('sudo wrendns self-update --channel edge --restart');
  await page.context().close();
});

test('api_910 unreachable helper shows the restart command', async ({ browser }) => {
  const { page } = await open(browser, 'admin', manualPlan({ reason: 'helper_unreachable', helper: 'unreachable' }));
  const dialog = await dialogFromSettings(page);
  const skip = dialog.getByTestId('update-skip');
  await expect(skip.getByTestId('update-skip-how')).toContainText('does not answer');
  await expect(skip.getByTestId('update-skip-cmd')).toContainText('sudo systemctl restart wrendns-update.socket wrendns-update-job.socket');
  await page.context().close();
});

test('api_910 locked off by root is said so', async ({ browser }) => {
  const { page } = await open(browser, 'admin', manualPlan({ reason: 'updates_off', helper: 'off', offBy: ['file'] }));
  const dialog = await dialogFromSettings(page);
  const how = dialog.getByTestId('update-skip-how');
  await expect(how).toContainText('Updates from the UI are locked off on this node by root');
  await expect(how).toContainText('[updates] from_ui = false in /etc/wrendns/wrendns.toml');
  await expect(how).toContainText('sudo wrendns update-helper disable');
  await page.context().close();
});

test('api_910 container and helm keep their steps', async ({ browser }) => {
  const { page } = await open(browser, 'admin', manualPlan({ reason: 'helm', installType: 'helm', channel: 'edge' }));
  const dialog = await dialogFromSettings(page);
  await expect(dialog.getByTestId('update-skip-how')).toContainText('Upgrade the chart: helm upgrade <release> oci://ghcr.io/nbacheller/charts/wrendns --devel');
  await page.keyboard.press('Escape');
  // The container's step (and this node's own step, with its command in a copy box on the panel).
  const { page: p2 } = await open(browser, 'admin', {
    ...manualPlan({ reason: 'container', installType: 'container' }),
  });
  const d2 = await dialogFromSettings(p2);
  await expect(d2.getByTestId('update-skip-how')).toContainText('Pull the new image and restart: docker compose pull && docker compose up -d (image tag :latest or the new version).');
  await p2.keyboard.press('Escape');
  await expect(p2.getByTestId('update-how-cmd')).toContainText('sudo wrendns self-update --restart');
  await page.context().close();
  await p2.context().close();
});

test('api_910 index moved offers the newer build', async ({ browser }) => {
  const moved = rollout({
    state: 'stopped',
    reason: 'index_moved',
    steps: [
      { number: 1, node: 'pi-a', state: 'updated', primary: false },
      { number: 2, node: 'pi-b', state: 'waiting', primary: true },
    ],
  });
  const { page, m } = await open(browser, 'admin', {
    me: { totpEnabled: false },
    overview: { node: 'pi-a', primary: 'pi-b', available: { ...AVAILABLE, version: '1.4.1' }, nodes: [member('pi-a', { version: '1.4.0', thisNode: true }), member('pi-b')], rollout: moved },
    plan: plan({ targetVersion: '1.4.1', planId: 'p2-new-plan', steps: [{ node: 'pi-a', kind: 'replica', from: '1.4.0', inPlace: false }, { node: 'pi-b', kind: 'primary', from: '1.3.2', inPlace: false }], skipped: [] }),
  });
  await page.goto('/#/settings?tab=system');
  await page.getByTestId('update-progress-open').click();
  const view = page.getByRole('dialog').getByTestId('update-progress');
  await expect(view.getByTestId('update-stopped')).toContainText('a newer build was published meanwhile');
  await expect(view.getByTestId('update-retry')).toHaveCount(0);
  await view.getByTestId('update-newer-build').click();
  // A new plan, and the proof again.
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByTestId('update-newer')).toContainText('your proof is asked again');
  await expect(dialog.getByRole('heading', { name: /Version 1\.4\.1/ })).toBeVisible();
  expect(m.plans).toBe(1);
  await dialog.getByTestId('update-password').fill(ADMIN.pass);
  await dialog.getByTestId('update-proof-go').click();
  await expect(page.getByRole('dialog').getByTestId('update-progress')).toBeVisible();
  expect(sentTo(m, '/rollout')[0].body).toMatchObject({ planId: 'p2-new-plan', password: ADMIN.pass });
  await page.context().close();
});

// ---- (10) and (11): the Cluster page, and who sees what.

const clusterNode = (nodeId: string, o: Json = {}): Json => ({
  nodeId,
  site: nodeId,
  ephemeral: false,
  witness: false,
  protocol: 4,
  role: 'replica',
  thisNode: false,
  eligible: true,
  version: '1.3.2',
  up: true,
  connected: true,
  link: 'inbound',
  lastSeenSecondsAgo: 1,
  rttMs: 3,
  configSeq: 9,
  configLag: 0,
  ready: true,
  qps: 10,
  servfailPercent: 0,
  upstreamP90Ms: 12,
  uptimeSeconds: 3600,
  restarts: 0,
  ...o,
});
const CLUSTER = {
  enabled: true,
  clusterId: 'c1',
  name: 'home',
  thisNode: 'pi-a',
  newestConfigSeq: 9,
  healthy: true,
  checks: [],
  events: [],
  conflicts: [],
  authority: 'primary',
  nodes: [clusterNode('pi-a', { thisNode: true, link: 'self' }), clusterNode('pi-b'), clusterNode('pi-c'), clusterNode('pi-d', { role: 'primary', version: '1.4.0' })],
};

test('api_910 cluster page banner and column', async ({ browser }) => {
  const { page, problems } = await open(browser, 'admin', { cluster: CLUSTER });
  await page.route('**/api/v1/cluster/rollout', (route) => route.fulfill({ json: { fromPrimary: true, canaries: [], bakeSecs: 300, stable: '1.9', stage: 'none', nodes: [] } }));
  await page.goto('/#/cluster');
  const banner = page.getByTestId('update-banner');
  await expect(banner).toContainText('Version 1.4.0 is available for 3 of 4 nodes', { timeout: 30_000 });
  await expect(banner.getByRole('button', { name: 'Update', exact: true })).toBeVisible();
  const col = (n: string) => page.locator(`#node-${n}`).getByTestId('cluster-node-update-state');
  await expect(col('pi-a')).toHaveText('1.4.0 available');
  await expect(col('pi-c')).toHaveText('container: update by hand');
  await expect(col('pi-d')).toHaveText('up to date');
  // A manual step opens under the state.
  await page.locator('#node-pi-c').getByText('How').click();
  await expect(page.locator('#node-pi-c').getByTestId('cluster-node-update-cmd')).toContainText('docker compose pull && docker compose up -d');
  // Under way: the banner follows the rollout and the column each node's step.
  await banner.getByRole('button', { name: 'Update', exact: true }).click();
  await expect(page.getByRole('dialog').getByTestId('update-plan')).toBeVisible();
  await page.keyboard.press('Escape');
  expect(problems).toEqual([]);
  await page.context().close();

  const running = rollout({
    steps: [
      { number: 1, node: 'pi-a', state: 'updated', primary: false },
      { number: 2, node: 'pi-b', state: 'baking', primary: false, bakeFromUnixSeconds: Math.floor(Date.now() / 1000) - 30 },
      { number: 3, node: 'pi-d', state: 'waiting', primary: true },
    ],
  });
  const { page: p2 } = await open(browser, 'viewer', { cluster: CLUSTER, overview: { ...cluster4(), rollout: running } });
  await p2.route('**/api/v1/cluster/rollout', (route) => route.fulfill({ json: { fromPrimary: true, canaries: [], bakeSecs: 300, stable: '1.9', stage: 'none', nodes: [] } }));
  await p2.goto('/#/cluster');
  await expect(p2.getByTestId('update-banner')).toContainText('Updating to 1.4.0: 1 of 3 nodes updated', { timeout: 30_000 });
  const c2 = (n: string) => p2.locator(`#node-${n}`).getByTestId('cluster-node-update-state');
  await expect(c2('pi-a')).toHaveText('updated');
  await expect(c2('pi-b')).toHaveText(/^baking, [45]:\d\d left$/);
  await expect(c2('pi-d')).toHaveText('waiting');
  await p2.context().close();
});

test('api_910 a viewer and an operator see no update button, an operator sees the plan', async ({ browser }) => {
  for (const who of ['viewer', 'operator'] as const) {
    const { page, m } = await open(browser, who, { cluster: CLUSTER });
    await page.route('**/api/v1/cluster/rollout', (route) => route.fulfill({ json: { fromPrimary: true, canaries: [], bakeSecs: 300, stable: '1.9', stage: 'none', nodes: [] } }));
    await page.goto('/#/cluster');
    await expect(page.getByTestId('update-banner')).toContainText('Version 1.4.0 is available', { timeout: 30_000 });
    await expect(page.getByTestId('update-open')).toHaveCount(0);
    await page.goto('/#/settings?tab=system');
    await expect(page.getByTestId('updates')).toBeVisible({ timeout: 30_000 });
    await expect(page.getByTestId('update-open')).toHaveCount(0);
    if (who === 'viewer') {
      await expect(page.getByTestId('update-plan-open')).toHaveCount(0);
    } else {
      await page.getByTestId('update-plan-open').click();
      const dialog = page.getByRole('dialog');
      await expect(dialog.getByTestId('update-step')).toHaveCount(3);
      await expect(dialog.getByTestId('update-admin-only')).toContainText('An admin starts the update');
      await expect(dialog.getByTestId('update-proof')).toHaveCount(0);
      expect(m.sent).toEqual([]);
    }
    await page.context().close();
  }
});

// ---- (12): the lazy chunk, WCAG on the dialog, the size budget.

/** WCAG relative luminance and contrast of two `rgb(r, g, b)` strings. */
const lum = (c: string): number => {
  const [r, g, b] = (c.match(/[\d.]+/g) ?? []).slice(0, 3).map((x) => {
    const v = Number(x) / 255;
    return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
const contrast = (a: string, b: string): number => {
  const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
};

test('api_910 the update dialog is a lazy chunk and passes the WCAG checks', async ({ browser }) => {
  const { page, problems } = await open(browser, 'admin', { me: { totpEnabled: true } });
  const chunks: string[] = [];
  page.on('request', (r) => {
    if (/\/assets\/UpdateFlow-[^/]*\.js/.test(r.url())) chunks.push(r.url());
  });
  await page.goto('/#/settings?tab=system');
  await expect(page.getByTestId('update-open')).toBeVisible({ timeout: 30_000 });
  expect(chunks, 'the update chunk is not loaded before the first click').toEqual([]);
  await page.getByTestId('update-open').click();
  const dialog = page.getByRole('dialog', { name: 'Update the cluster' });
  await expect(dialog.getByTestId('update-plan')).toBeVisible();
  expect(chunks.length).toBeGreaterThan(0);
  // WCAG: a named modal dialog that holds the focus; every field has a name; text contrast 4.5:1.
  await expect(dialog).toHaveAttribute('aria-modal', 'true');
  expect(await dialog.evaluate((d) => d.contains(document.activeElement))).toBe(true);
  for (const field of await dialog.locator('input, select, textarea').all()) {
    expect(await field.evaluate((e) => !!(e.getAttribute('aria-label') || (e as HTMLInputElement).labels?.length))).toBe(true);
  }
  for (const button of await dialog.getByRole('button').all()) {
    expect((await button.innerText()).trim() || (await button.getAttribute('aria-label')), 'a button has a name').toBeTruthy();
  }
  const pairs = await dialog.locator('p, li, label, h3, h4, button').evaluateAll((els) =>
    els
      .filter((e) => (e as HTMLElement).innerText.trim() && (e as HTMLElement).offsetParent !== null)
      .map((e) => {
        let bg = 'rgba(0, 0, 0, 0)';
        for (let n: Element | null = e; n; n = n.parentElement) {
          const c = getComputedStyle(n).backgroundColor;
          if (!/rgba\(.*, 0\)$/.test(c) && c !== 'transparent') {
            bg = c;
            break;
          }
        }
        return { text: (e as HTMLElement).innerText.slice(0, 40), fg: getComputedStyle(e).color, bg };
      }),
  );
  expect(pairs.length).toBeGreaterThan(5);
  for (const p of pairs) {
    if (p.bg.startsWith('rgba(0, 0, 0, 0)')) continue;
    expect(contrast(p.fg, p.bg), `contrast of "${p.text}"`).toBeGreaterThanOrEqual(4.5);
  }
  await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).toHaveCount(0);
  expect(problems).toEqual([]);
  await page.context().close();
});

// A part that loads on demand has its build in its file name, so a page from before a version change
// asks for a file that the node has no more.
for (const [name, upgraded] of [['another version', true], ['the same version', false]] as const) {
  test(`api_005 a part of the UI that is gone offers a reload, ${name}`, async ({ browser }) => {
    const { page } = await open(browser, 'admin');
    const gone = /\/assets\/(UpdateFlow|Map|World)-[^/]*\.js/;
    await page.route(gone, (route) => route.fulfill({ status: 404 }));
    const root = (u: URL) => u.pathname === '/';
    await page.route(root, async (route) => {
      if (route.request().resourceType() !== 'fetch') return route.fallback();
      const html = await (await route.fetch()).text();
      expect(html, 'the entry file is found by this name').toMatch(/\/assets\/index-[\w-]+\.js/);
      await route.fulfill({ contentType: 'text/html', body: upgraded ? html.replace(/index-[\w-]+\.js/, 'index-0therBld.js') : html });
    });
    const says = async (box: ReturnType<Page['locator']>, what: string) => {
      if (upgraded) {
        await expect(box).toContainText('WrenDNS now runs a different version');
        await expect(box).not.toContainText('Error');
      } else {
        await expect(box).toContainText(`${what} didn't load.`);
        await expect(box).not.toContainText('different version');
      }
      await expect(box.getByRole('button', { name: 'Reload the page' })).toBeVisible();
    };
    for (const [path, what] of [['/#/map', 'The Network map page'], ['/#/world', 'The World view page']]) {
      await page.goto(path);
      await says(page.getByRole('main').getByRole('alert'), what);
    }
    await page.goto('/#/settings?tab=system');
    await page.getByTestId('update-open').click();
    await says(page.getByTestId('update-load-failed'), 'The update view');
    // After the reload the page and its parts are of one build again.
    await page.unroute(gone);
    await page.unroute(root);
    const loaded = page.waitForEvent('load');
    await page.getByTestId('load-failed-reload').click();
    await loaded;
    await dialogFromSettings(page);
    await page.context().close();
  });
}

// ---- Issue #323: the primary is the source, the by-hand command waits, the check interval is a setting.

test('ops_903 with the helper present the by-hand command waits under Update by hand instead', async ({ browser }) => {
  // REQ: OPS-903, API-910 (ADR-1125 point 31) — the button is the way: the command is not always on show.
  const { page, problems } = await open(browser, 'admin');
  await page.goto('/#/settings?tab=system');
  await expect(page.getByTestId('update-open')).toBeVisible({ timeout: 30_000 });
  const details = page.getByTestId('update-how-details');
  await expect(details).toBeVisible();
  await expect(details.getByText('Update by hand instead')).toBeVisible();
  await expect(page.getByTestId('update-how-cmd')).toBeHidden();
  await details.getByText('Update by hand instead').click();
  await expect(page.getByTestId('update-how-cmd')).toBeVisible();
  await expect(page.getByTestId('update-how-cmd')).toContainText('sudo wrendns self-update --restart');
  expect(problems).toEqual([]);
  await page.context().close();
});

test('clu_902 a node shows the primary\'s release and when the primary checked', async ({ browser }) => {
  // REQ: CLU-902, OPS-004 (ADR-1125 point 31) — Settings says what the primary's index says.
  const checked = Math.floor(Date.now() / 1000) - 120;
  const overview = cluster4();
  overview.available = { ...AVAILABLE, version: '1.4.1', state: 'available', checkedUnixSeconds: checked, fromPrimary: true };
  const { page, problems } = await open(browser, 'admin', { overview });
  await page.goto('/#/settings?tab=system');
  const status = page.getByTestId('updates');
  await expect(status).toContainText('Update available', { timeout: 30_000 });
  await expect(status).toContainText('1.4.1');
  await expect(status).toContainText('by the primary');
  expect(problems).toEqual([]);
  await page.context().close();
});

test('ops_004 the check interval is a setting that saves', async ({ browser }) => {
  // REQ: OPS-004 (ADR-1125 point 31) — Settings → System: "How often to look for a new build", the
  // default first, saved with the other update fields kept, and applied at once.
  const { page, problems } = await open(browser, 'admin');
  const sent: { dryRun: boolean; body: Json }[] = [];
  await page.route('**/api/v1/node-settings', (route) =>
    route.fulfill({
      json: {
        node: 'pi-a',
        sections: [{ section: 'updates', fields: { check: true, from_ui: true }, setByFile: [], pendingRestart: false, restartOnly: false, stored: false }],
      },
    }),
  );
  await page.route('**/api/v1/updates-settings/*', (route) => {
    const req = route.request();
    if (req.method() !== 'PUT') return route.fallback();
    const dryRun = new URL(req.url()).searchParams.get('dryRun') === 'true';
    sent.push({ dryRun, body: req.postDataJSON() });
    return route.fulfill({ json: { applied: !dryRun, configVersion: 1, impact: 'Applies at once on `pi-a`: its next release check follows the new interval.', warnings: [] } });
  });
  await page.goto('/#/settings?tab=system');
  const card = page.getByTestId('node-switches');
  const select = card.getByTestId('updates-interval');
  await expect(select).toBeVisible({ timeout: 30_000 });
  await expect(select).toHaveValue('');
  await expect(select.locator('option').first()).toHaveText('Default (1 hour on edge, 24 hours on stable)');
  await expect(select.locator('option')).toHaveText([
    'Default (1 hour on edge, 24 hours on stable)',
    'Every 15 minutes',
    'Every hour',
    'Every 6 hours',
    'Every 24 hours',
    'Every 7 days',
  ]);
  await select.selectOption('3600');
  const preview = page.getByTestId('node-switches-preview');
  await expect(preview).toContainText('Applies at once');
  await preview.getByRole('button', { name: 'Apply' }).click();
  await expect(card).toContainText('Saved. It applies at once.');
  expect(sent.map((x) => x.dryRun)).toEqual([true, false]);
  expect(sent[1].body).toEqual({ check: true, from_ui: true, check_interval_secs: 3600 });
  expect(problems).toEqual([]);
  await page.context().close();
});

test('api_910 the main bundle and dist stay under 600 KiB gzipped, the update chunk apart', () => {
  const dist = resolve(process.cwd(), 'dist');
  const files: { rel: string; size: number }[] = [];
  const walk = (d: string) => {
    for (const f of readdirSync(d)) {
      const p = join(d, f);
      if (statSync(p).isDirectory()) walk(p);
      else files.push({ rel: p.slice(dist.length + 1).replace(/\\/g, '/'), size: statSync(p).size });
    }
  };
  walk(dist);
  const main = files.filter((f) => /^assets\/index-.*\.(js|css)\.gz$/.test(f.rel)).reduce((s, f) => s + f.size, 0);
  const chunk = files.filter((f) => /^assets\/UpdateFlow-.*\.(js|css)(\.gz)?$/.test(f.rel)).reduce((s, f) => s + f.size, 0);
  const total = files.reduce((s, f) => s + f.size, 0);
  console.log(`main ${(main / 1024).toFixed(1)} KiB, update chunk ${(chunk / 1024).toFixed(1)} KiB, dist ${(total / 1024).toFixed(1)} KiB gzipped`);
  expect(chunk, 'the update views are their own chunk').toBeGreaterThan(0);
  expect(main).toBeLessThanOrEqual(560 * 1024);
  expect(total).toBeLessThanOrEqual(600 * 1024); // ADR-1200
});
