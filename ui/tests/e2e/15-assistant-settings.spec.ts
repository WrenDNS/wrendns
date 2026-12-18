// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: AGT-904, API-913 (T59.2 AC9; ADR-1149; design sections 5, 9 and 11) — Settings → Assistant. Against
// the real server: an admin's fresh session reads the card (off, no key, the price table), turns the
// assistant on with a monthly cap and sees it saved; every setting has a control with its mark and the
// card's help topic opens; an API token is refused on the route (`session_required`). With `page.route`
// mocks: an operator's read-only card, a raised cap refused with `reauth_required` and the card's
// sentence, the usage view with each person's day, the local allowance and a stale price table. The file
// runs after the admin exists (`1-ui.spec.ts`) and turns the assistant off again at the end.
import { expect, test, type BrowserContext, type Page, type Route } from '@playwright/test';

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
    if (m.type() === 'error' && !/status of (40[0134]|409|422|429|503) \(/.test(m.text())) problems.push(`console: ${m.text()} ${m.location().url}`);
  });
  await page.goto('/');
  await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });
  csrf = (await (await page.request.get('/api/v1/auth/status')).json()).csrfToken as string;
});

test.afterEach(async () => {
  await page.unrouteAll({ behavior: 'ignoreErrors' });
  expect(problems, 'no page errors or CSP violations').toEqual([]);
});

test.afterAll(async () => {
  await page.request
    .put('/api/v1/assistant/settings', { headers: h(), data: { enabled: false, monthly_cap_usd: 5 } })
    .catch(() => {});
  await ctx.close();
});

const card = () => page.getByTestId('assistant-card');
const SETTINGS = ['enabled', 'model', 'effort', 'monthly_cap_usd', 'daily_budget_usd', 'conversation_budget_usd', 'retention_days', 'pseudonymize', 'viewers', 'anthropic_key'];

test('agt_904 an admin turns the assistant on with a monthly cap', async () => {
  await page.goto('/#/settings?tab=assistant');
  await expect(card()).toBeVisible();
  await expect(card().getByTestId('assistant-key-state')).toHaveText('No key is stored.');
  await expect(card().getByTestId('assistant-enabled')).not.toBeChecked();
  for (const k of SETTINGS) await expect(card().locator(`[data-setting="assistant.${k}"]`), k).toHaveCount(1);
  // The price table the node counts with.
  await card().getByText('Prices the node counts with').click();
  await expect(card().getByTestId('assistant-prices')).toContainText('claude-sonnet-5-5');
  await expect(card()).toContainText('checked 2026-12-18');
  // On with a cap of $12 (the session is fresh, so setting the first cap is allowed).
  await card().getByTestId('assistant-enabled').check();
  await card().getByTestId('assistant-cap').fill('12');
  await card().getByTestId('assistant-save').click();
  await expect(card().getByTestId('assistant-saved')).toBeVisible();
  const v = await (await page.request.get('/api/v1/assistant/settings')).json();
  expect(v.settings.enabled).toBe(true);
  expect(v.settings.monthly_cap_usd).toBe(12);
  expect(v.dailyBudgetEffectiveUsd).toBeCloseTo(2.4);
  await expect(card().getByTestId('assistant-daily')).toHaveAttribute('placeholder', /2\.40/);
  await expect(card().getByTestId('assistant-usage')).toContainText('spent on this node since it started, of $12.00');
  // Until the cluster-wide count lands, the card says the caps are counted per node.
  await expect(card().getByTestId('assistant-per-node')).toContainText('on each node separately');
});

test('agt_904 the card has its help topic', async () => {
  await page.goto('/#/settings?tab=assistant');
  await card().getByRole('button', { name: 'Help: Set up the troubleshooting assistant' }).click();
  await expect(page.getByTestId('help-panel')).toContainText('assistant.anthropic_key');
  await expect(page.getByTestId('help-panel')).toContainText('counted on each node separately');
  await page.keyboard.press('Escape');
});

test('agt_904 the routes refuse an API token', async () => {
  const tok = await page.request.post('/api/v1/tokens', { headers: h(), data: { name: 'assistant-e2e' } });
  expect(tok.status(), await tok.text()).toBe(201);
  const bearer = { authorization: `Bearer ${(await tok.json()).token as string}` };
  const other = await page.context().browser()!.newContext({ baseURL: page.url().split('/#')[0] });
  try {
    const r = await other.request.get('/api/v1/assistant/settings', { headers: bearer });
    expect(r.status()).toBe(403);
    expect(((await r.json()) as { code: string }).code).toBe('session_required');
  } finally {
    await other.close();
    const tokens = (await (await page.request.get('/api/v1/tokens')).json()).items as { id: string; name: string }[];
    for (const t of tokens.filter((x) => x.name === 'assistant-e2e')) await page.request.delete(`/api/v1/tokens/${t.id}`, { headers: h() });
  }
});

test('agt_904 budgets below one call are flagged and refused with the reason', async () => {
  await page.goto('/#/');
  await page.goto('/#/settings?tab=assistant');
  await expect(card().getByTestId('assistant-floor')).toContainText('$0.8250');
  await expect(card().getByTestId('assistant-enabled')).toBeChecked();
  await expect(card().getByTestId('assistant-floor-warning')).toHaveCount(0);
  // A $2 cap leaves a default daily budget of $0.40, under one call's $0.825.
  await card().getByTestId('assistant-cap').fill('2');
  await expect(card().getByTestId('assistant-floor-warning')).toContainText('20 % of the cap');
  await card().getByTestId('assistant-save').click();
  await expect(card().getByRole('alert')).toContainText('daily_budget_usd');
  await expect(card().getByRole('alert')).toContainText('20 %');
  // A $0.10 conversation budget holds no call on Claude Opus 5.5.
  await card().getByTestId('assistant-cap').fill('12');
  await card().getByTestId('assistant-conversation').fill('0.1');
  await expect(card().getByTestId('assistant-floor-warning')).toContainText('Claude Opus 5.5');
  await card().getByTestId('assistant-save').click();
  await expect(card().getByRole('alert')).toContainText('conversation_budget_usd');
  const v = await (await page.request.get('/api/v1/assistant/settings')).json();
  expect(v.settings.monthly_cap_usd).toBe(12);
  expect(v.settings.conversation_budget_usd).toBe(0.5);
});

test('agt_904 the remote opt-ins are a guarded change on this node', async () => {
  await page.goto('/#/');
  await page.goto('/#/settings?tab=assistant');
  const box = card().getByTestId('assistant-remote');
  for (const k of ['assistant_remote_chat', 'assistant_remote_approve']) await expect(box.locator(`[data-setting="api.${k}"]`), k).toHaveCount(1);
  await expect(box.getByTestId('assistant-remote-approve')).toBeDisabled();
  await expect(box.getByTestId('guarded-start-assistant-remote')).toBeDisabled();
  const apply = async () => {
    await box.getByTestId('guarded-start-assistant-remote').click();
    await expect(box.getByTestId('guarded-preview')).toBeVisible();
    const phrase = (await box.getByTestId('guarded-phrase').textContent()) ?? '';
    await box.getByTestId('guarded-phrase-input').fill(phrase);
    await box.getByTestId('guarded-apply').click();
    const reauth = box.getByTestId('guarded-reauth');
    if (await reauth.isVisible().catch(() => false)) {
      await box.getByTestId('guarded-reauth-password').fill(ADMIN.pass);
      await box.getByTestId('guarded-reauth-go').click();
    }
    await expect(box.getByTestId('guarded-done')).toBeVisible({ timeout: 30_000 });
  };
  // On: chat and approval through the relay; the review marks it as weakening security.
  await box.getByTestId('assistant-remote-chat').check();
  await box.getByTestId('assistant-remote-approve').check();
  await box.getByTestId('guarded-start-assistant-remote').click();
  await expect(box.getByTestId('guarded-weakens')).toBeVisible();
  await expect(box.getByTestId('guarded-effect')).toContainText('approve its proposals');
  await box.getByTestId('guarded-back').click();
  await apply();
  let v = await (await page.request.get('/api/v1/assistant/settings')).json();
  expect([v.status.remoteChat, v.status.remoteApprove]).toEqual([true, true]);
  // Off again: unchecking chat unchecks approval.
  await page.goto('/#/');
  await page.goto('/#/settings?tab=assistant');
  await expect(box.getByTestId('assistant-remote-chat')).toBeChecked();
  await box.getByTestId('assistant-remote-chat').uncheck();
  await expect(box.getByTestId('assistant-remote-approve')).not.toBeChecked();
  await apply();
  v = await (await page.request.get('/api/v1/assistant/settings')).json();
  expect([v.status.remoteChat, v.status.remoteApprove]).toEqual([false, false]);
});

/** A settings view as the server answers it, with `over` laid on top. */
function view(over: Record<string, unknown> = {}) {
  return {
    settings: { enabled: true, model: 'claude-sonnet-5-5', effort: 'medium', monthly_cap_usd: 10, conversation_budget_usd: 0.5, retention_days: 30, pseudonymize: true, viewers: false },
    source: 'override',
    setByFile: [],
    keyStored: true,
    canEdit: true,
    dailyBudgetEffectiveUsd: 2,
    termsUrl: 'https://www.anthropic.com/legal/commercial-terms',
    status: {
      prices: [{ model: 'claude-sonnet-5-5', input: 2, cacheWrite: 2.5, cacheRead: 0.1, output: 10 }],
      pricesChecked: '2026-12-18',
      pricesStale: false,
      usage: { month: '2026-12', monthSpentUsd: 1.25, monthReservedUsd: 0, today: [], allowanceInUse: false, allowanceSpentUsd: 0 },
      callFloorUsd: 0.825,
      conversationFloorUsd: 0.34,
      remoteChat: false,
      remoteApprove: false,
    },
    ...over,
  };
}

async function mockView(v: Record<string, unknown>, put?: (r: Route) => Promise<void>) {
  await page.route('**/api/v1/assistant/settings*', async (r) => {
    if (r.request().method() === 'PUT' && put) return put(r);
    await r.fulfill({ json: v });
  });
}

test('agt_904 an operator sees the card read-only', async () => {
  await mockView(view({ canEdit: false }));
  await page.goto('/#/');
  await page.goto('/#/settings?tab=assistant');
  await expect(card().getByTestId('assistant-readonly')).toBeVisible();
  await expect(card().getByTestId('assistant-save')).toHaveCount(0);
  await expect(card().getByTestId('assistant-cap')).toBeDisabled();
  await expect(card().getByTestId('assistant-key-state')).toHaveText('A key is stored.');
});

test('agt_904 a raised cap without a fresh sign-in is refused with the reason', async () => {
  await mockView(view(), async (r) => {
    await r.fulfill({
      status: 403,
      contentType: 'application/problem+json',
      body: JSON.stringify({ type: 'https://wrendns.com/problems/reauth_required', title: 'Recent sign-in needed', status: 403, code: 'reauth_required', detail: 'this needs a sign-in within the last 10 minutes; yours is older' }),
    });
  });
  await page.goto('/#/');
  await page.goto('/#/settings?tab=assistant');
  await card().getByTestId('assistant-cap').fill('50');
  await card().getByTestId('assistant-save').click();
  await expect(card().getByTestId('assistant-reauth')).toContainText('sign-in from the last 10 minutes');
});

test('agt_904 the usage view shows each person, the allowance and a stale table', async () => {
  const v = view();
  (v.status as Record<string, unknown>).pricesStale = true;
  (v.status as Record<string, unknown>).usage = {
    month: '2026-12', monthSpentUsd: 3.5, monthReservedUsd: 0.4,
    today: [{ person: '1', spentUsd: 0.75 }, { person: '7', spentUsd: 0.1 }],
    allowanceInUse: true, allowanceSpentUsd: 0.2,
  };
  await mockView(v);
  await page.goto('/#/');
  await page.goto('/#/settings?tab=assistant');
  await expect(card().getByTestId('assistant-usage')).toContainText('$3.50 spent on this node since it started, of $10.00');
  await expect(card().getByTestId('assistant-usage')).toContainText('$0.4000 reserved by running calls');
  await expect(card().getByTestId('assistant-allowance')).toContainText('local allowance');
  await expect(card().getByTestId('assistant-today')).toContainText('0.7500');
  await card().getByText('Prices the node counts with').click();
  await expect(card().getByTestId('assistant-prices-stale')).toBeVisible();
});
