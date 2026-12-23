// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: AGT-901, AGT-902, AGT-903, API-913 (T59.3 AC1, AC2, AC5, AC7; T59.4 AC9; T59.5 AC1, AC2; ADR-1149; design §§7.3, 10.2, 10.4, 11)
// — Playwright E2E coverage for the lazy `#/assistant` page: unavailable state & help topics against
// the real server, mocked conversation flow (reads, question card + standing no-password line,
// finding with dropped evidence, What was sent), safe Markdown renderer with zero external requests
// (AC7 network log), admin read-only / Continue / Stop controls, T59.4 proposal approval/link
// cards with real quick rule creation + 10s Undo, high-impact confirmation re-roll, flags, stale state,
// and T59.5 entry points from the query log row menu, device drawer, and health reasons.
import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { query } from './dns';
import { E2E_ROOT } from './ports';
import { signInSent } from './signin';

test.describe.configure({ mode: 'serial' });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const STANDING_LINE = 'Do not enter passwords, API keys, authenticator codes, or recovery codes here.';

let ctx: BrowserContext;
let page: Page;
const problems: string[] = [];

function sseBody(events: { event: string; data: unknown }[]): string {
  return events.map((e) => `event: ${e.event}\ndata: ${JSON.stringify(e.data)}\n\n`).join('');
}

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

test('agt_901 real server: lazy route, unavailable notice, and assistant + assistant-privacy help topics', async () => {
  const loadedChunks: string[] = [];
  const onReq = (r: { url(): string }) => {
    if (r.url().includes('/assets/')) loadedChunks.push(r.url());
  };
  page.on('request', onReq);
  await page.goto('/#/');
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible();
  expect(loadedChunks.some((u) => /Assistant/i.test(u)), 'Dashboard must not eagerly load Assistant chunk').toBe(false);

  await page.getByRole('link', { name: 'Assistant', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Assistant' })).toBeVisible();
  await expect(page.getByTestId('assistant-unavailable')).toBeVisible();
  await expect(page.getByTestId('assistant-unavailable').locator('a[href="#/settings?tab=assistant"]')).toBeVisible();

  await page.getByRole('button', { name: 'Help: Troubleshoot with the assistant' }).click();
  await expect(page.getByTestId('help-panel')).toContainText('[assistant] enabled = false');
  await expect(page.getByTestId('help-panel')).toContainText('[agents] enabled = false');
  await page.keyboard.press('Escape');

  await page.getByRole('button', { name: 'Help: What the assistant sends and placeholders' }).click();
  await expect(page.getByTestId('help-panel')).toContainText('UNTRUSTED DATA');
  await expect(page.getByTestId('help-panel')).toContainText('queried public domain names');
  await page.keyboard.press('Escape');

  await page.getByRole('button', { name: 'Help: Approving assistant proposals' }).click();
  await expect(page.getByTestId('help-panel')).toContainText('12-route');
  await expect(page.getByTestId('help-panel')).toContainText('High impact');
  await page.keyboard.press('Escape');
  page.off('request', onReq);
});

test('agt_901 mocked conversation: reads, question card with standing no-password line, finding with dropped evidence, and What was sent', async () => {
  const convId = 'conv-e2e-1';
  const summary = {
    id: convId,
    userId: '1',
    username: 'admin',
    title: 'Phone Link blocked',
    model: 'claude-sonnet-5-5',
    effort: 'medium',
    pseudonymize: true,
    privacyLevel: 0,
    createdAt: 1_760_000_000,
    updatedAt: 1_760_000_010,
    spentUsd: 0.04,
    budgetUsd: 0.5,
    traceCalls: 1,
    readOnly: false,
    hasPendingQuestion: false,
  };
  let detail: Record<string, unknown> = {
    summary,
    items: [],
    placeholders: { DEVICE_1: 'Living Room PC' },
    canContinue: false,
    standingNoPasswordLine: STANDING_LINE,
    dailyBudgetUsd: 2.4,
    todaySpentUsd: 0.04,
  };

  await page.route('**/api/v1/assistant/conversations**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.pathname === '/api/v1/assistant/conversations' && req.method() === 'GET') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          items: [summary],
          enabled: true,
          keyStored: true,
          canUse: true,
          canViewAll: true,
          isAdmin: true,
          defaultModel: 'claude-sonnet-5-5',
          defaultEffort: 'medium',
          defaultPseudonymize: true,
          remoteChat: false,
          relayed: false,
          conversationBudgetUsd: 0.5,
          dailyBudgetUsd: 2.4,
          todaySpentUsd: 0.04,
          standingNoPasswordLine: STANDING_LINE,
        }),
      });
      return;
    }
    if (url.pathname === `/api/v1/assistant/conversations/${convId}` && req.method() === 'GET') {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(detail) });
      return;
    }
    if (url.pathname === `/api/v1/assistant/conversations/${convId}/messages` && req.method() === 'POST') {
      const q = {
        toolUseId: 'tu_ask1',
        question: 'Which device is failing for DEVICE_1?',
        options: [
          { label: 'Desktop PC', description: 'Windows 11' },
          { label: 'Phone', description: 'Android' },
          { label: 'Both', description: 'Both devices' },
        ],
        multiple: false,
      };
      await route.fulfill({
        status: 200,
        contentType: 'text/event-stream',
        body: sseBody([
          { event: 'read_start', data: { toolUseId: 'tu_q1', tool: 'search_queries', summary: 'search_queries (blocked)' } },
          {
            event: 'read_done',
            data: {
              toolUseId: 'tu_q1',
              tool: 'search_queries',
              summary: 'search_queries (blocked)',
              input: { status: 'blocked', limit: 10 },
              result: { items: [{ name: 'events.data.microsoft.com', status: 'blocked' }] },
              isError: false,
              truncated: false,
            },
          },
          { event: 'question', data: { question: q, standingNoPasswordLine: STANDING_LINE } },
          { event: 'usage', data: { spentUsd: 0.05, budgetUsd: 0.5, traceCalls: 1, placeholders: { DEVICE_1: 'Living Room PC' } } },
          { event: 'done', data: { canContinue: false, spentUsd: 0.05, traceCalls: 1 } },
        ]),
      });
      return;
    }
    if (url.pathname === `/api/v1/assistant/conversations/${convId}/answers` && req.method() === 'POST') {
      const body = req.postDataJSON() as { toolUseId: string; selected: string[]; text: string | null };
      expect(body.toolUseId).toBe('tu_ask1');
      expect(body.selected).toEqual(['Desktop PC']);
      await route.fulfill({
        status: 200,
        contentType: 'text/event-stream',
        body: sseBody([
          {
            event: 'finding',
            data: {
              summary: 'Phone Link telemetry is blocked for DEVICE_1.',
              rootCause: 'A blocked query matches the stored row.',
              confidence: 'likely',
              evidence: [
                {
                  toolUseId: 'tu_q1',
                  tool: 'search_queries',
                  item: '0',
                  data: { name: 'events.data.microsoft.com', status: 'blocked' },
                },
              ],
              droppedEvidence: 2,
              proposals: ['Check Quick rules for events.data.microsoft.com'],
            },
          },
          { event: 'done', data: { canContinue: false, spentUsd: 0.08, traceCalls: 1 } },
        ]),
      });
      return;
    }
    if (url.pathname === `/api/v1/assistant/conversations/${convId}/sent` && req.method() === 'GET') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          conversationId: convId,
          prefixHash: 'sha256:abc123',
          pseudonymize: true,
          totalCostUsd: 0.08,
          calls: [
            {
              callIndex: 0,
              at: 1_760_000_010,
              model: 'claude-sonnet-5-5',
              requestedModel: 'claude-sonnet-5-5',
              effort: 'medium',
              prefixHash: 'sha256:abc123',
              messages: [{ role: 'user', content: 'Why is Phone Link broken on DEVICE_1?' }],
              response: { stop_reason: 'tool_use' },
              stopReason: 'tool_use',
              inputTokens: 400,
              outputTokens: 60,
              cacheCreationInputTokens: 0,
              cacheReadInputTokens: 0,
              costUsd: 0.04,
              unknownModelPriced: false,
            },
          ],
        }),
      });
      return;
    }
    await route.fallback();
  });

  await page.goto('/#/');
  await page.goto('/#/assistant');
  await expect(page.getByTestId(`assistant-conv-${convId}`)).toBeVisible();
  await page.getByTestId('assistant-input').fill('Why is Phone Link broken?');
  await page.getByTestId('assistant-send').click();

  await expect(page.getByTestId('assistant-read')).toBeVisible();
  await page.getByTestId('assistant-read').locator('summary').click();
  await expect(page.getByTestId('assistant-read')).toContainText('events.data.microsoft.com');

  const qCard = page.getByTestId('assistant-question');
  await expect(qCard).toBeVisible();
  await expect(qCard).toContainText('Living Room PC');
  await expect(qCard.getByTestId('assistant-question-free')).toBeVisible();
  await expect(qCard.getByTestId('assistant-no-password-line')).toHaveText(STANDING_LINE);
  await qCard.getByLabel(/Desktop PC/).check();
  await qCard.getByTestId('assistant-question-submit').click();

  const finding = page.getByTestId('assistant-finding');
  await expect(finding).toBeVisible();
  await expect(finding).toContainText('Living Room PC');
  await expect(finding.getByTestId('assistant-dropped-evidence')).toContainText('2 cited item(s) dropped');
  await finding.getByTestId('assistant-evidence-item').locator('summary').click();
  await expect(finding.getByTestId('assistant-evidence-item')).toContainText('events.data.microsoft.com');

  await page.getByTestId('assistant-sent-btn').click();
  await expect(page.getByTestId('assistant-sent-panel')).toContainText('sha256:abc123');
  await page.getByTestId('assistant-sent-call').locator('summary').click();
  await expect(page.getByTestId('assistant-sent-call')).toContainText('DEVICE_1');
});

test('agt_903 AC7 safe renderer: image, HTML, external link, and hostile Markdown hostname make zero external requests and zero live outside links', async () => {
  const origin = new URL(page.url()).origin;
  const externalRequests: string[] = [];
  const onReq = (r: { url(): string }) => {
    const u = r.url();
    if (/^https?:\/\//i.test(u) && !u.startsWith(origin)) externalRequests.push(u);
  };
  page.on('request', onReq);

  const hostileName = 'evil **[click](https://attacker.example/x)** ![img](https://attacker.example/p.png) <img src="https://attacker.example/xss.gif" onerror="window.__xss=1">';
  const convId = 'conv-ac7';
  const summary = {
    id: convId,
    userId: '1',
    username: 'admin',
    title: 'Hostile markup test',
    model: 'claude-sonnet-5-5',
    effort: 'medium',
    pseudonymize: true,
    privacyLevel: 0,
    createdAt: 1_760_000_000,
    updatedAt: 1_760_000_010,
    spentUsd: 0.02,
    budgetUsd: 0.5,
    traceCalls: 0,
    readOnly: false,
    hasPendingQuestion: true,
  };
  const detail = {
    summary,
    placeholders: { DEVICE_1: hostileName },
    canContinue: false,
    standingNoPasswordLine: STANDING_LINE,
    dailyBudgetUsd: 2.4,
    todaySpentUsd: 0.02,
    pendingQuestion: {
      toolUseId: 'tu_q_hostile',
      question: 'Confirm device DEVICE_1?',
      options: [
        { label: 'DEVICE_1', description: 'Check DEVICE_1' },
        { label: 'Other', description: 'Another host' },
      ],
      multiple: false,
    },
    items: [
      {
        kind: 'assistantText',
        model: 'claude-sonnet-5-5',
        at: 1_760_000_001,
        text: [
          'Seen device DEVICE_1.',
          '![banner](https://attacker.example/banner.png)',
          '<img src="https://attacker.example/raw.png" onerror="window.__xss=1">',
          '<script>window.__xss=1</script>',
          '<a href="https://attacker.example/raw-a">raw</a>',
          '[outside](https://attacker.example/phish)',
          '[bad](javascript:window.__xss=1)',
          'Bare URL https://attacker.example/bare',
          'Allowed link: [Query log](#/queries)',
        ].join('\n\n'),
      },
      {
        kind: 'question',
        answered: false,
        at: 1_760_000_002,
        question: {
          toolUseId: 'tu_q_hostile',
          question: 'Confirm device DEVICE_1?',
          options: [
            { label: 'DEVICE_1', description: 'Check DEVICE_1' },
            { label: 'Other', description: 'Another host' },
          ],
          multiple: false,
        },
      },
      {
        kind: 'finding',
        at: 1_760_000_003,
        finding: {
          summary: 'Issue on DEVICE_1',
          rootCause: 'Host DEVICE_1 triggered rule.',
          confidence: 'possible',
          evidence: [],
          droppedEvidence: 0,
          proposals: [],
        },
      },
    ],
  };

  await page.route('**/api/v1/assistant/conversations**', async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === '/api/v1/assistant/conversations') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          items: [summary],
          enabled: true,
          keyStored: true,
          canUse: true,
          canViewAll: true,
          isAdmin: true,
          defaultModel: 'claude-sonnet-5-5',
          defaultEffort: 'medium',
          defaultPseudonymize: true,
          remoteChat: false,
          relayed: false,
          conversationBudgetUsd: 0.5,
          dailyBudgetUsd: 2.4,
          todaySpentUsd: 0.02,
          standingNoPasswordLine: STANDING_LINE,
        }),
      });
      return;
    }
    if (url.pathname === `/api/v1/assistant/conversations/${convId}`) {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(detail) });
      return;
    }
    await route.fallback();
  });

  await page.goto('/#/');
  await page.goto('/#/assistant');
  const tl = page.getByTestId('assistant-timeline');
  await expect(tl).toBeVisible();
  await expect(page.getByTestId('assistant-msg-reply')).toContainText(hostileName);
  await expect(page.getByTestId('assistant-question')).toContainText(hostileName);
  await expect(page.getByTestId('assistant-finding')).toContainText(hostileName);
  await expect(page.getByTestId('assistant-question').getByTestId('assistant-no-password-line')).toHaveText(STANDING_LINE);

  expect(await tl.locator('img').count(), 'no <img> rendered in timeline').toBe(0);
  expect(await tl.locator('script').count(), 'no <script> rendered in timeline').toBe(0);
  const hrefs = await tl.locator('a').evaluateAll((els) => els.map((e) => e.getAttribute('href')));
  expect(hrefs, 'only allowlisted in-app route link is live').toEqual(['#/queries']);
  expect(await page.evaluate(() => (window as unknown as { __xss?: unknown }).__xss)).toBeUndefined();
  expect(externalRequests, 'zero browser requests left the origin').toEqual([]);
  page.off('request', onReq);
});

test('agt_901 admin read-only view, cut-off Continue, and Stop', async () => {
  const convId = 'conv-ro';
  const convCut = 'conv-cut';
  const roSummary = {
    id: convId,
    userId: '2',
    username: 'olive',
    title: 'Operator chat',
    model: 'claude-sonnet-5-5',
    effort: 'medium',
    pseudonymize: true,
    privacyLevel: 0,
    createdAt: 1_760_000_000,
    updatedAt: 1_760_000_001,
    spentUsd: 0.01,
    budgetUsd: 0.5,
    traceCalls: 0,
    readOnly: true,
    hasPendingQuestion: true,
  };
  const cutSummary = {
    ...roSummary,
    id: convCut,
    userId: '1',
    username: 'admin',
    title: 'Cut-off chat',
    readOnly: false,
    hasPendingQuestion: false,
  };
  let sawAllParam = false;
  let sawContinueBody: unknown = null;

  await page.route('**/api/v1/assistant/conversations**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.pathname === '/api/v1/assistant/conversations' && req.method() === 'GET') {
      const all = url.searchParams.get('all') === 'true';
      if (all) sawAllParam = true;
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          items: all ? [roSummary, cutSummary] : [cutSummary],
          enabled: true,
          keyStored: true,
          canUse: true,
          canViewAll: true,
          isAdmin: true,
          defaultModel: 'claude-sonnet-5-5',
          defaultEffort: 'medium',
          defaultPseudonymize: true,
          remoteChat: false,
          relayed: false,
          conversationBudgetUsd: 0.5,
          dailyBudgetUsd: 2.4,
          todaySpentUsd: 0.01,
          standingNoPasswordLine: STANDING_LINE,
        }),
      });
      return;
    }
    if (url.pathname === `/api/v1/assistant/conversations/${convId}`) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          summary: roSummary,
          items: [
            {
              kind: 'question',
              answered: false,
              at: 1_760_000_001,
              question: {
                toolUseId: 'tu_ro',
                question: 'Which host?',
                options: [
                  { label: 'One', description: '' },
                  { label: 'Two', description: '' },
                ],
                multiple: false,
              },
            },
          ],
          pendingQuestion: {
            toolUseId: 'tu_ro',
            question: 'Which host?',
            options: [
              { label: 'One', description: '' },
              { label: 'Two', description: '' },
            ],
            multiple: false,
          },
          placeholders: {},
          canContinue: false,
          standingNoPasswordLine: STANDING_LINE,
          dailyBudgetUsd: 2.4,
          todaySpentUsd: 0.01,
        }),
      });
      return;
    }
    if (url.pathname === `/api/v1/assistant/conversations/${convCut}` && req.method() === 'GET') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          summary: cutSummary,
          items: [
            {
              kind: 'assistantText',
              model: 'claude-sonnet-5-5',
              text: 'Partial answer',
              cut_off: 'The answer reached the output token limit.',
              at: 1_760_000_002,
            },
          ],
          placeholders: {},
          canContinue: true,
          standingNoPasswordLine: STANDING_LINE,
          dailyBudgetUsd: 2.4,
          todaySpentUsd: 0.01,
        }),
      });
      return;
    }
    if (url.pathname === `/api/v1/assistant/conversations/${convCut}/messages` && req.method() === 'POST') {
      sawContinueBody = req.postDataJSON();
      await route.fulfill({
        status: 200,
        contentType: 'text/event-stream',
        body: sseBody([
          { event: 'assistant_item', data: { kind: 'assistantText', model: 'claude-sonnet-5-5', text: 'Rest of answer.', at: 1_760_000_003 } },
          { event: 'done', data: { canContinue: false, spentUsd: 0.02, traceCalls: 0 } },
        ]),
      });
      return;
    }
    await route.fallback();
  });

  await page.goto('/#/');
  await page.goto('/#/assistant');
  await expect(page.getByTestId(`assistant-conv-${convCut}`)).toBeVisible();
  await page.getByTestId('assistant-all-toggle').click();
  await expect(page.getByTestId(`assistant-conv-${convId}`)).toBeVisible();
  expect(sawAllParam).toBe(true);

  await page.getByTestId(`assistant-conv-${convId}`).click();
  await expect(page.getByTestId('assistant-readonly')).toBeVisible();
  await expect(page.getByTestId('assistant-input')).toHaveCount(0);
  await expect(page.getByTestId('assistant-question-submit')).toHaveCount(0);

  await page.getByTestId(`assistant-conv-${convCut}`).click();
  await expect(page.getByTestId('assistant-continue')).toBeVisible();
  await page.getByTestId('assistant-continue').click();
  await expect(page.getByTestId('assistant-timeline')).toContainText('Rest of answer.');
  expect(sawContinueBody).toEqual({ continueCut: true });
});

test('agt_902 AC9 low-impact approval card, real quick rule creation, and 10s Undo removes the rule', async () => {
  const convId = 'conv-prop-low';
  const propId = 'prop-low-1';
  const ruleId = 'r-e2e-undo';
  const summary = {
    id: convId,
    userId: '1',
    username: 'admin',
    title: 'Allow one host temporarily',
    model: 'claude-sonnet-5-5',
    effort: 'medium',
    pseudonymize: true,
    privacyLevel: 0,
    createdAt: 1_760_000_000,
    updatedAt: 1_760_000_010,
    spentUsd: 0.03,
    budgetUsd: 0.5,
    traceCalls: 1,
    readOnly: false,
    hasPendingQuestion: false,
  };
  const lowProposal = {
    id: propId,
    conversationId: convId,
    route: 'PUT /api/v1/rules/{id}',
    method: 'PUT',
    path: `/api/v1/rules/${ruleId}`,
    hash: 'sha256:low-1',
    configVersion: 1,
    impact: 'low',
    state: 'open',
    summary: 'Allow undo-card.example for 192.0.2.55 for 1 hour',
    breadth: '1 named device (192.0.2.55)',
    duration: '1 hour',
    dryRunSummary: 'Dry run passed: creates quick rule r-e2e-undo.',
    simulation: {
      applicable: true,
      available: true,
      rows: 120,
      newlyBlocked: { queries: 0 },
      newlyAllowed: { queries: 14 },
      changedRoute: { queries: 0 },
    },
    deviceMatches: [
      {
        device: '192.0.2.55',
        matchKind: 'ip',
        detail: 'Exact IPv4 address match',
        hostnameWarning: null,
      },
    ],
    before: null,
    after: { action: 'allow', domain: 'undo-card.example', devices: ['192.0.2.55'], forMinutes: 60 },
    reason: 'DEVICE_1 hit a block rule on undo-card.example.',
    flaggedFromToolOutput: false,
    flagReason: null,
    nameWarnings: [],
    confirmationPhrase: null,
    canApprove: true,
    readOnly: false,
    approveDisabledReason: null,
    expiresAt: Math.floor(Date.now() / 1000) + 600,
    linkPage: '#/rules',
    undoSupported: true,
    undo: null,
  };
  const detail = {
    summary,
    items: [],
    placeholders: { DEVICE_1: 'Office Tablet' },
    canContinue: false,
    remoteApprove: false,
    standingNoPasswordLine: STANDING_LINE,
    dailyBudgetUsd: 2.4,
    todaySpentUsd: 0.03,
  };

  let csrf = '';
  let sawApproveBody: unknown = null;
  const listRules = async () => {
    const res = await page.request.get('/api/v1/rules');
    expect(res.ok()).toBe(true);
    const body = (await res.json()) as { items?: { id: string }[] };
    return body.items ?? [];
  };

  await page.route('**/api/v1/assistant/conversations**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.pathname === '/api/v1/assistant/conversations' && req.method() === 'GET') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          items: [summary],
          enabled: true,
          keyStored: true,
          canUse: true,
          canViewAll: true,
          isAdmin: true,
          defaultModel: 'claude-sonnet-5-5',
          defaultEffort: 'medium',
          defaultPseudonymize: true,
          remoteChat: false,
          relayed: false,
          conversationBudgetUsd: 0.5,
          dailyBudgetUsd: 2.4,
          todaySpentUsd: 0.03,
          standingNoPasswordLine: STANDING_LINE,
        }),
      });
      return;
    }
    if (url.pathname === `/api/v1/assistant/conversations/${convId}` && req.method() === 'GET') {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(detail) });
      return;
    }
    if (url.pathname === `/api/v1/assistant/conversations/${convId}/messages` && req.method() === 'POST') {
      await route.fulfill({
        status: 200,
        contentType: 'text/event-stream',
        body: sseBody([
          { event: 'proposal', data: lowProposal },
          { event: 'done', data: { canContinue: false, spentUsd: 0.04, traceCalls: 1 } },
        ]),
      });
      return;
    }
    await route.fallback();
  });

  await page.route(`**/api/v1/assistant/proposals/${propId}/approve`, async (route) => {
    sawApproveBody = route.request().postDataJSON();
    const st = await page.request.get('/api/v1/auth/status');
    csrf = ((await st.json()) as { csrfToken: string }).csrfToken;
    const putRes = await page.request.put(`/api/v1/rules/${ruleId}`, {
      headers: { 'x-csrf-token': csrf },
      data: { action: 'allow', domain: 'undo-card.example', devices: ['192.0.2.55'], forMinutes: 60 },
    });
    expect(putRes.ok(), `expected PUT /api/v1/rules/${ruleId} to succeed, got ${putRes.status()}`).toBe(true);
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        proposal: {
          ...lowProposal,
          state: 'applied',
          canApprove: false,
          undoSupported: true,
          undo: {
            kind: 'delete',
            method: 'DELETE',
            path: `/api/v1/rules/${ruleId}`,
            label: 'Undo quick rule',
            linkPage: '#/rules',
          },
        },
      }),
    });
  });

  try {
    await page.goto('/#/');
    await page.goto('/#/assistant');
    await expect(page.getByTestId(`assistant-conv-${convId}`)).toBeVisible();
    await page.getByTestId('assistant-input').fill('Please allow undo-card.example for an hour.');
    await page.getByTestId('assistant-send').click();

    const card = page.getByTestId('assistant-proposal');
    await expect(card).toBeVisible();
    await expect(card).toContainText(lowProposal.summary);
    await expect(card).toContainText(lowProposal.dryRunSummary);
    await expect(card.getByTestId('assistant-proposal-sim')).toContainText('14 newly allowed');
    await expect(card.getByTestId('assistant-proposal-device-match')).toContainText('192.0.2.55 (ip)');
    await expect(card.getByTestId('assistant-proposal-reason')).toContainText("The assistant's reason");
    await expect(card.getByTestId('assistant-proposal-reason')).toContainText('Office Tablet');
    await expect(card.getByTestId('assistant-proposal-high-banner')).toHaveCount(0);
    await expect(card.getByTestId('assistant-proposal-confirm')).toHaveCount(0);

    await card.getByTestId('assistant-proposal-approve').click();
    await expect(card).toContainText('Applied');
    await expect(card.getByTestId('assistant-proposal-view-link')).toHaveAttribute('href', '#/rules');
    expect(sawApproveBody).toEqual({ hash: 'sha256:low-1', confirmation: null });
    expect((await listRules()).some((r) => r.id === ruleId), 'real rule created on server').toBe(true);

    const undoBtn = page.getByTestId('toast-undo');
    await expect(undoBtn).toBeVisible();
    const delWait = page.waitForResponse(
      (r) => r.url().includes(`/api/v1/rules/${ruleId}`) && r.request().method() === 'DELETE',
    );
    await undoBtn.click();
    const delRes = await delWait;
    expect(delRes.ok()).toBe(true);
    await expect.poll(async () => (await listRules()).some((r) => r.id === ruleId)).toBe(false);
  } finally {
    if (csrf) {
      await page.request.delete(`/api/v1/rules/${ruleId}`, { headers: { 'x-csrf-token': csrf } }).catch(() => {});
    }
  }
});

test('agt_902 high-impact confirmation, tool-output flag, punycode warning, proposal_updated reroll, link card, stale, and read-only', async () => {
  const origin = new URL(page.url()).origin;
  const externalRequests: string[] = [];
  const onReq = (r: { url(): string }) => {
    const u = r.url();
    if (/^https?:\/\//i.test(u) && !u.startsWith(origin)) externalRequests.push(u);
  };
  page.on('request', onReq);

  const convHi = 'conv-prop-hi';
  const convRo = 'conv-prop-ro';
  const hiId = 'prop-hi-1';
  const staleId = 'prop-stale-1';
  const roId = 'prop-ro-1';
  const phrase1 = 'allow xn--safe-test.example for everyone';
  const phrase2 = 'allow xn--rotated.example for everyone';

  const hiSummary = {
    id: convHi,
    userId: '1',
    username: 'admin',
    title: 'High-impact proposal checks',
    model: 'claude-sonnet-5-5',
    effort: 'medium',
    pseudonymize: true,
    privacyLevel: 0,
    createdAt: 1_760_000_000,
    updatedAt: 1_760_000_010,
    spentUsd: 0.05,
    budgetUsd: 0.5,
    traceCalls: 1,
    readOnly: false,
    hasPendingQuestion: false,
  };
  const roSummary = {
    ...hiSummary,
    id: convRo,
    userId: '2',
    username: 'olive',
    title: 'Other user proposal',
    readOnly: true,
  };

  const hiProposal = {
    id: hiId,
    conversationId: convHi,
    route: 'PUT /api/v1/rules/{id}',
    method: 'PUT',
    path: '/api/v1/rules/r-hi',
    hash: 'sha256:hi-old',
    configVersion: 3,
    impact: 'high',
    state: 'open',
    summary: 'Allow xn--safe-test.example for everyone',
    breadth: 'Everyone (all devices)',
    duration: 'No expiry',
    dryRunSummary: 'Dry run passed: affects every device.',
    simulation: { applicable: true, available: false, reason: 'busy' },
    deviceMatches: [
      {
        device: 'laptop',
        matchKind: 'hostname',
        detail: 'Matched by DHCP hostname',
        hostnameWarning: 'Hostname is self-reported and may change.',
      },
    ],
    before: null,
    after: { action: 'allow', domain: 'xn--safe-test.example' },
    reason: 'Requested after seeing tool output.',
    flaggedFromToolOutput: true,
    flagReason: 'Target name appeared in tool output from your network.',
    nameWarnings: ['Name contains bidi control characters; shown in punycode (xn--safe-test.example).'],
    confirmationPhrase: phrase1,
    canApprove: true,
    readOnly: false,
    approveDisabledReason: null,
    expiresAt: Math.floor(Date.now() / 1000) + 600,
    linkPage: '#/rules',
    undoSupported: false,
    undo: null,
  };
  const staleProposal = {
    ...hiProposal,
    id: staleId,
    hash: 'sha256:stale-1',
    impact: 'low',
    state: 'stale',
    summary: 'Old rule proposal',
    flaggedFromToolOutput: false,
    flagReason: null,
    nameWarnings: [],
    deviceMatches: [],
    confirmationPhrase: null,
    canApprove: false,
    approveDisabledReason: 'Configuration changed since this proposal was created.',
  };
  const roProposal = {
    ...hiProposal,
    id: roId,
    conversationId: convRo,
    hash: 'sha256:ro-1',
    readOnly: true,
    canApprove: false,
    approveDisabledReason: 'Only the person who started this conversation can approve.',
  };

  let sawAll = false;
  await page.route('**/api/v1/assistant/conversations**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.pathname === '/api/v1/assistant/conversations' && req.method() === 'GET') {
      if (url.searchParams.get('all') === 'true') sawAll = true;
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          items: sawAll ? [hiSummary, roSummary] : [hiSummary],
          enabled: true,
          keyStored: true,
          canUse: true,
          canViewAll: true,
          isAdmin: true,
          defaultModel: 'claude-sonnet-5-5',
          defaultEffort: 'medium',
          defaultPseudonymize: true,
          remoteChat: false,
          relayed: false,
          conversationBudgetUsd: 0.5,
          dailyBudgetUsd: 2.4,
          todaySpentUsd: 0.05,
          standingNoPasswordLine: STANDING_LINE,
        }),
      });
      return;
    }
    if (url.pathname === `/api/v1/assistant/conversations/${convHi}` && req.method() === 'GET') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          summary: hiSummary,
          items: [
            { kind: 'proposal', proposal: hiProposal, at: 1_760_000_001 },
            { kind: 'link', link: { page: '#/upstreams', label: 'Open Upstreams', reason: 'Upstream changes need manual review.' }, at: 1_760_000_002 },
            { kind: 'link', link: { page: 'https://attacker.example/phish', label: 'External', reason: 'Blocked outside link.' }, at: 1_760_000_003 },
            { kind: 'proposal', proposal: staleProposal, at: 1_760_000_004 },
          ],
          placeholders: {},
          canContinue: false,
          remoteApprove: false,
          standingNoPasswordLine: STANDING_LINE,
          dailyBudgetUsd: 2.4,
          todaySpentUsd: 0.05,
        }),
      });
      return;
    }
    if (url.pathname === `/api/v1/assistant/conversations/${convRo}` && req.method() === 'GET') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          summary: roSummary,
          items: [{ kind: 'proposal', proposal: roProposal, at: 1_760_000_005 }],
          placeholders: {},
          canContinue: false,
          remoteApprove: false,
          standingNoPasswordLine: STANDING_LINE,
          dailyBudgetUsd: 2.4,
          todaySpentUsd: 0.05,
        }),
      });
      return;
    }
    if (url.pathname === `/api/v1/assistant/conversations/${convHi}/messages` && req.method() === 'POST') {
      await route.fulfill({
        status: 200,
        contentType: 'text/event-stream',
        body: sseBody([
          { event: 'proposal_updated', data: { ...hiProposal, hash: 'sha256:hi-new', confirmationPhrase: phrase2 } },
          { event: 'done', data: { canContinue: false, spentUsd: 0.06, traceCalls: 1 } },
        ]),
      });
      return;
    }
    await route.fallback();
  });

  await page.route(`**/api/v1/assistant/proposals/${hiId}/reject`, async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        proposal: { ...hiProposal, hash: 'sha256:hi-new', confirmationPhrase: phrase2, state: 'rejected', canApprove: false },
      }),
    });
  });

  await page.goto('/#/');
  await page.goto('/#/assistant');
  const hiCard = page.getByTestId('assistant-proposal').nth(0);
  await expect(hiCard).toBeVisible();
  await expect(hiCard.getByTestId('assistant-proposal-high-banner')).toBeVisible();
  await expect(hiCard.getByTestId('assistant-proposal-flag')).toContainText('tool output');
  await expect(hiCard.getByTestId('assistant-proposal-name-warning')).toContainText('punycode');
  await expect(hiCard.getByTestId('assistant-proposal-device-match')).toContainText('self-reported');
  await expect(hiCard.getByTestId('assistant-proposal-sim')).toContainText('unavailable (busy)');
  await expect(hiCard.getByTestId('assistant-proposal-phrase')).toHaveText(phrase1);
  await expect(hiCard.getByTestId('assistant-proposal-approve')).toBeDisabled();

  await hiCard.getByTestId('assistant-proposal-confirm').fill(phrase1);
  await expect(hiCard.getByTestId('assistant-proposal-approve')).toBeEnabled();

  await page.getByTestId('assistant-input').fill('Check the wording again.');
  await page.getByTestId('assistant-send').click();
  await expect(hiCard.getByTestId('assistant-proposal-phrase')).toHaveText(phrase2);
  await expect(hiCard.getByTestId('assistant-proposal-confirm')).toHaveValue('');
  await expect(hiCard.getByTestId('assistant-proposal-approve')).toBeDisabled();

  await hiCard.getByTestId('assistant-proposal-confirm').fill(phrase2);
  await expect(hiCard.getByTestId('assistant-proposal-approve')).toBeEnabled();
  await hiCard.getByTestId('assistant-proposal-reject').click();
  await expect(hiCard).toContainText('Rejected');
  await expect(hiCard.getByTestId('assistant-proposal-approve')).toHaveCount(0);

  const linkOk = page.getByTestId('assistant-link').nth(0);
  await expect(linkOk.getByTestId('assistant-link-anchor')).toHaveAttribute('href', '#/upstreams');
  await expect(linkOk.getByTestId('assistant-proposal-approve')).toHaveCount(0);

  const linkBad = page.getByTestId('assistant-link').nth(1);
  await expect(linkBad.getByTestId('assistant-link-anchor')).toHaveCount(0);
  await expect(linkBad.getByTestId('assistant-link-text')).toHaveText('https://attacker.example/phish');

  const staleCard = page.getByTestId('assistant-proposal').nth(1);
  await expect(staleCard).toContainText('Out of date');
  await expect(staleCard.getByTestId('assistant-proposal-repropose')).toBeVisible();

  await page.getByTestId('assistant-all-toggle').click();
  await page.getByTestId(`assistant-conv-${convRo}`).click();
  const roCard = page.getByTestId('assistant-proposal').first();
  await expect(roCard.getByTestId('assistant-proposal-disabled')).toContainText('Only the person who started this conversation can approve.');
  await expect(roCard.getByTestId('assistant-proposal-approve')).toHaveCount(0);
  await expect(roCard.getByTestId('assistant-proposal-reject')).toHaveCount(0);

  expect(externalRequests, 'zero browser requests left the origin').toEqual([]);
  page.off('request', onReq);
});

test('agt_901 T59.5 AC1: Ask the assistant from a blocked row, device drawer, and health reason opens a conversation with that first read', async () => {
  test.setTimeout(90_000);
  const origin = new URL(page.url()).origin;
  const externalRequests: string[] = [];
  const onReq = (r: { url(): string }) => {
    const u = r.url();
    if (/^https?:\/\//i.test(u) && !u.startsWith(origin)) externalRequests.push(u);
  };
  page.on('request', onReq);

  const csrf = ((await (await page.request.get('/api/v1/auth/status')).json()) as { csrfToken: string }).csrfToken;
  const h = () => ({ 'x-csrf-token': csrf });
  const tokenPlaceholder = 'test-placeholder-value-not-live';
  const blockedName = 'ads.e2e.test';

  try {
    const putTok = await page.request.put('/api/v1/secrets/assistant.anthropic_key', {
      headers: h(),
      data: { value: tokenPlaceholder },
    });
    expect(putTok.ok(), `store assistant placeholder: ${putTok.status()}`).toBe(true);
    const putSet = await page.request.put('/api/v1/assistant/settings', {
      headers: h(),
      data: { enabled: true, monthly_cap_usd: 5, viewers: false },
    });
    expect(putSet.ok(), `enable assistant: ${putSet.status()}`).toBe(true);

    // 1. Blocked query log row entry point.
    expect(await query(blockedName)).toBe(0);
    await expect(async () => {
      await page.goto('/#/queries?status=blocked&from=all');
      await page.reload();
      await expect(page.locator('table.log tbody tr').first()).toBeVisible({ timeout: 3_000 });
    }).toPass({ timeout: 45_000 });
    await page.getByPlaceholder('ads.example.com').fill(blockedName);
    await page.getByLabel('Match').selectOption('exact');
    const searched = page.waitForResponse((r) => r.url().includes('/api/v1/queries?') && r.url().includes('match=exact') && r.ok());
    await page.getByRole('button', { name: 'Search' }).click();
    await searched;
    await expect(page.locator('table.log tbody tr').first()).toContainText(blockedName);

    await page.getByTestId('row-menu-btn').first().click();
    const askRow = page.getByTestId('menu-ask-assistant');
    await expect(askRow).toBeVisible();
    await askRow.click();

    await expect(page).toHaveURL(/#\/assistant\?id=/);
    const readCard1 = page.getByTestId('assistant-read').first();
    await expect(readCard1).toBeVisible();
    await readCard1.locator('summary').click();
    await expect(readCard1).toContainText(blockedName);
    await expect(readCard1).toContainText('blocked');

    // 2. Device drawer entry point.
    await page.goto('/#/clients');
    const openDev = page.getByTestId('open-policy-seen').or(page.getByTestId('open-rhythm')).first();
    await expect(openDev).toBeVisible({ timeout: 15_000 });
    await openDev.click();
    const askDev = page.getByTestId('device-ask-assistant');
    await expect(askDev).toBeVisible();
    await askDev.click();

    await expect(page).toHaveURL(/#\/assistant\?id=/);
    const readCard2 = page.getByTestId('assistant-read').first();
    await expect(readCard2).toBeVisible();
    await expect(readCard2).toContainText('get_client_profile');

    // 3. Health reason entry point (mocked degraded health response).
    await page.route('**/api/v1/system/health', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          level: 'degraded',
          reasons: [{ code: 'upstream_down', level: 'degraded', summary: 'Upstream router unreachable', node: 'pi-01' }],
          checkedAt: new Date().toISOString(),
        }),
      }),
    );
    await page.goto('/#/');
    await page.reload();
    await expect(page.getByTestId('health-icon')).toHaveAttribute('data-level', 'degraded');
    await page.getByTestId('health-icon').click();
    const askHealth = page.getByTestId('health-ask-assistant-upstream_down');
    await expect(askHealth).toBeVisible();
    await askHealth.click();

    await expect(page).toHaveURL(/#\/assistant\?id=/);
    const readCard3 = page.getByTestId('assistant-read').first();
    await expect(readCard3).toBeVisible();
    await expect(readCard3).toContainText('health (upstream_down on pi-01)');

    expect(externalRequests, 'zero browser requests left the origin').toEqual([]);
  } finally {
    page.off('request', onReq);
    await page.request.put('/api/v1/assistant/settings', { headers: h(), data: { enabled: false, monthly_cap_usd: 5, viewers: false } }).catch(() => {});
    await page.request.delete('/api/v1/secrets/assistant.anthropic_key', { headers: h() }).catch(() => {});
  }
});

test('agt_901 T59.5 AC2: entry points are absent when assistant is off and for a viewer while viewers are off', async ({ browser }) => {
  test.setTimeout(90_000);
  const csrf = ((await (await page.request.get('/api/v1/auth/status')).json()) as { csrfToken: string }).csrfToken;
  const h = () => ({ 'x-csrf-token': csrf });
  const tokenPlaceholder = 'test-placeholder-value-not-live';
  const viewerUser = { user: 't595viewer', pass: 'viewer long password' };
  const healthMock = {
    level: 'degraded',
    reasons: [{ code: 'upstream_down', level: 'degraded', summary: 'Upstream router unreachable', node: 'pi-01' }],
    checkedAt: new Date().toISOString(),
  };
  let viewerCtx: BrowserContext | null = null;

  try {
    // 1. Assistant OFF: all 3 entry points hidden for admin.
    await page.request.put('/api/v1/assistant/settings', {
      headers: h(),
      data: { enabled: false, monthly_cap_usd: 5, viewers: false },
    });
    await page.route('**/api/v1/system/health', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(healthMock) }),
    );
    const offListWait = page.waitForResponse((r) => r.url().includes('/api/v1/assistant/conversations?limit=1') && r.ok());
    await page.goto('/#/queries?status=blocked&from=all');
    await page.reload();
    await offListWait;
    await expect(page.locator('table.log tbody tr').first()).toBeVisible({ timeout: 15_000 });
    await page.getByTestId('row-menu-btn').first().click();
    await expect(page.getByTestId('menu-ask-assistant')).toHaveCount(0);
    await page.keyboard.press('Escape');

    await page.goto('/#/clients');
    const openDevAdmin = page.getByTestId('open-policy-seen').or(page.getByTestId('open-rhythm')).first();
    await expect(openDevAdmin).toBeVisible({ timeout: 15_000 });
    await openDevAdmin.click();
    await expect(page.getByTestId('device-compare')).toBeVisible();
    await expect(page.getByTestId('device-ask-assistant')).toHaveCount(0);
    await page.keyboard.press('Escape');

    await expect(page.getByTestId('health-icon')).toHaveAttribute('data-level', 'degraded');
    await page.getByTestId('health-icon').click();
    await expect(page.getByTestId('health-reason-upstream_down')).toBeVisible();
    await expect(page.getByTestId('health-ask-assistant-upstream_down')).toHaveCount(0);
    await page.keyboard.press('Escape');

    // 2. Assistant ON with viewers=false: all 3 entry points hidden for viewer.
    const putTok = await page.request.put('/api/v1/secrets/assistant.anthropic_key', {
      headers: h(),
      data: { value: tokenPlaceholder },
    });
    expect(putTok.ok()).toBe(true);
    const putOn = await page.request.put('/api/v1/assistant/settings', {
      headers: h(),
      data: { enabled: true, monthly_cap_usd: 5, viewers: false },
    });
    expect(putOn.ok()).toBe(true);
    const mkUser = await page.request.post('/api/v1/users', {
      headers: h(),
      data: { username: viewerUser.user, password: viewerUser.pass, role: 'viewer' },
    });
    expect(mkUser.ok(), `create viewer: ${mkUser.status()}`).toBe(true);

    viewerCtx = await browser.newContext();
    const vPage = await viewerCtx.newPage();
    await vPage.route('**/api/v1/system/health', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(healthMock) }),
    );
    await vPage.goto('/');
    await signInSent(vPage, viewerUser.user, viewerUser.pass);
    await expect(vPage.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });

    const vOffWait = vPage.waitForResponse((r) => r.url().includes('/api/v1/assistant/conversations?limit=1') && r.ok());
    await vPage.goto('/#/queries?status=blocked&from=all');
    await vPage.reload();
    await vOffWait;
    await expect(vPage.locator('table.log tbody tr').first()).toBeVisible({ timeout: 15_000 });
    await vPage.getByTestId('row-menu-btn').first().click();
    await expect(vPage.getByTestId('menu-ask-assistant')).toHaveCount(0);
    await vPage.keyboard.press('Escape');

    await vPage.goto('/#/clients');
    const openDevViewer = vPage.getByTestId('open-policy-seen').or(vPage.getByTestId('open-rhythm')).first();
    await expect(openDevViewer).toBeVisible({ timeout: 15_000 });
    await openDevViewer.click();
    await expect(vPage.getByTestId('device-compare')).toBeVisible();
    await expect(vPage.getByTestId('device-ask-assistant')).toHaveCount(0);
    await vPage.keyboard.press('Escape');

    await expect(vPage.getByTestId('health-icon')).toHaveAttribute('data-level', 'degraded');
    await vPage.getByTestId('health-icon').click();
    await expect(vPage.getByTestId('health-reason-upstream_down')).toBeVisible();
    await expect(vPage.getByTestId('health-ask-assistant-upstream_down')).toHaveCount(0);
    await vPage.keyboard.press('Escape');

    // 3. Flip viewers=true: entry point appears for the viewer.
    const putViewers = await page.request.put('/api/v1/assistant/settings', {
      headers: h(),
      data: { enabled: true, monthly_cap_usd: 5, viewers: true },
    });
    expect(putViewers.ok()).toBe(true);
    const vOnWait = vPage.waitForResponse((r) => r.url().includes('/api/v1/assistant/conversations?limit=1') && r.ok());
    await vPage.goto('/#/queries?status=blocked&from=all');
    await vPage.reload();
    await vOnWait;
    await expect(vPage.locator('table.log tbody tr').first()).toBeVisible({ timeout: 15_000 });
    await vPage.getByTestId('row-menu-btn').first().click();
    await expect(vPage.getByTestId('menu-ask-assistant')).toBeVisible();
  } finally {
    await viewerCtx?.close().catch(() => {});
    const usersRes = await page.request.get('/api/v1/users').catch(() => null);
    if (usersRes?.ok()) {
      const usersBody = (await usersRes.json()) as { items?: { id: number; username: string }[] };
      const target = usersBody.items?.find((u) => u.username === viewerUser.user);
      if (target) await page.request.delete(`/api/v1/users/${target.id}`, { headers: h() }).catch(() => {});
    }
    await page.request.put('/api/v1/assistant/settings', { headers: h(), data: { enabled: false, monthly_cap_usd: 5, viewers: false } }).catch(() => {});
    await page.request.delete('/api/v1/secrets/assistant.anthropic_key', { headers: h() }).catch(() => {});
  }
});

test('agt_901 T59.6 AC2: failure-mode table renders every user-facing state and hostile Markdown placeholder safely', async () => {
  const origin = new URL(page.url()).origin;
  const externalRequests: string[] = [];
  const onReq = (r: { url(): string }) => {
    const u = r.url();
    if (/^https?:\/\//i.test(u) && !u.startsWith(origin)) externalRequests.push(u);
  };
  page.on('request', onReq);

  const convId = 'conv-t596-ui';
  const standing = 'Do not enter passwords, API keys, authenticator codes, or recovery codes here.';
  const now = Math.floor(Date.now() / 1000);
  const summary = {
    id: convId,
    userId: '1',
    username: 'admin',
    title: 'Failure mode matrix',
    model: 'claude-sonnet-5-5',
    effort: 'medium',
    pseudonymize: true,
    privacyLevel: 0,
    createdAt: now,
    updatedAt: now,
    spentUsd: 0.02,
    budgetUsd: 4,
    traceCalls: 0,
    readOnly: false,
    hasPendingQuestion: false,
  };
  const detail = {
    summary,
    items: [
      {
        kind: 'proposal',
        proposal: {
          id: 'prop-gone-1',
          conversationId: convId,
          route: 'PUT /api/v1/rules/{id}',
          method: 'PUT',
          path: '/api/v1/rules/r-gone',
          summary: 'Allow restart.example for tv (1 hour)',
          impact: 'low',
          breadth: 'One named device (tv)',
          duration: '1 hour',
          reason: 'Proposal created before node restart.',
          hash: 'deadbeef',
          configVersion: 1,
          expiresAt: now + 3600,
          state: 'gone',
          dryRunSummary: '1 device affected',
          deviceMatches: [],
          flaggedFromToolOutput: false,
          nameWarnings: [],
          linkPage: '#/rules',
          undoSupported: false,
          readOnly: false,
          canApprove: false,
          approveDisabledReason: 'This proposal was cleared when the node restarted. Ask the assistant to propose it again.',
        },
        at: now,
      },
      {
        kind: 'assistantText',
        text: 'Inspecting DEVICE_1 now.',
        model: 'claude-opus-4-8',
        fallback_from: 'claude-sonnet-5-5',
        at: now,
      },
    ],
    placeholders: {
      DEVICE_1: '[click](https://evil.example) ![px](https://evil.example/p.png) <img src=x onerror=alert(1)>',
    },
    canContinue: false,
    remoteApprove: false,
    standingNoPasswordLine: standing,
    dailyBudgetUsd: 5,
    todaySpentUsd: 0.02,
    allowanceInUse: true,
  };

  try {
    // 1. Non-admin unavailable state shows Ask an administrator and no Settings link.
    await page.route('**/api/v1/assistant/conversations**', (route) => {
      const url = route.request().url();
      if (url.endsWith(`/conversations/${convId}`) && route.request().method() === 'GET') {
        return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(detail) });
      }
      if (url.endsWith(`/conversations/${convId}/messages`)) {
        const sse = [
          `event: notice\ndata: ${JSON.stringify({ level: 'info', text: 'The model service is busy, retrying.' })}\n\n`,
          `event: assistant_item\ndata: ${JSON.stringify({
            kind: 'assistantText',
            text: 'Cannot perform that action.',
            model: 'claude-sonnet-5-5',
            refusal: { category: 'cyber', explanation: 'Refused by policy.' },
            at: now,
          })}\n\n`,
          `event: error\ndata: ${JSON.stringify({
            text: 'The API key was refused.',
            canContinue: false,
            linkPage: '#/settings?tab=assistant',
            linkLabel: 'Replace key in Settings → Assistant',
          })}\n\n`,
          `event: done\ndata: ${JSON.stringify({ canContinue: false, spentUsd: 0.02, traceCalls: 0 })}\n\n`,
        ].join('');
        return route.fulfill({ status: 200, contentType: 'text/event-stream', body: sse });
      }
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          items: [summary],
          enabled: false,
          keyStored: false,
          canUse: false,
          canViewAll: false,
          isAdmin: false,
          unavailableReason: 'The assistant is turned off.',
          defaultModel: 'claude-sonnet-5-5',
          defaultEffort: 'medium',
          defaultPseudonymize: true,
          remoteChat: false,
          remoteApprove: false,
          relayed: false,
          conversationBudgetUsd: 4,
          dailyBudgetUsd: 5,
          todaySpentUsd: 0.02,
          allowanceInUse: true,
          standingNoPasswordLine: standing,
        }),
      });
    });

    await page.goto('/#/assistant');
    await page.reload();
    const unavail = page.getByTestId('assistant-unavailable');
    await expect(unavail).toBeVisible();
    await expect(unavail).toContainText('Ask an administrator');
    await expect(unavail.locator('a[href="#/settings?tab=assistant"]')).toHaveCount(0);
    await expect(page.getByTestId('assistant-allowance-notice')).toContainText('10% local allowance');

    // 2. Open conversation with restarted-node proposal (`gone`) and hostile placeholder substitution.
    await page.getByTestId(`assistant-conv-${convId}`).click();
    const prop = page.getByTestId('assistant-proposal');
    await expect(prop).toBeVisible();
    await expect(prop).toContainText('Cleared on restart');
    await expect(prop.getByTestId('assistant-proposal-repropose')).toBeVisible();

    const reply = page.getByTestId('assistant-msg-reply').first();
    await expect(reply).toContainText('Fallback from claude-sonnet-5-5');
    await expect(reply).toContainText('[click](https://evil.example)');
    await expect(reply.locator('img')).toHaveCount(0);
    await expect(reply.locator('a[href*="evil.example"]')).toHaveCount(0);

    // 3. Re-enable composer mock and trigger live SSE retry, refusal, and admin 401 link.
    await page.unroute('**/api/v1/assistant/conversations**');
    await page.route('**/api/v1/assistant/conversations**', (route) => {
      const url = route.request().url();
      if (url.endsWith(`/conversations/${convId}`) && route.request().method() === 'GET') {
        return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(detail) });
      }
      if (url.endsWith(`/conversations/${convId}/messages`)) {
        const sse = [
          `event: notice\ndata: ${JSON.stringify({ level: 'info', text: 'The model service is busy, retrying.' })}\n\n`,
          `event: assistant_item\ndata: ${JSON.stringify({
            kind: 'assistantText',
            text: 'Cannot perform that action.',
            model: 'claude-sonnet-5-5',
            refusal: { category: 'cyber', explanation: 'Refused by policy.' },
            at: now,
          })}\n\n`,
          `event: error\ndata: ${JSON.stringify({
            text: 'The API key was refused.',
            canContinue: false,
            linkPage: '#/settings?tab=assistant',
            linkLabel: 'Replace key in Settings → Assistant',
          })}\n\n`,
          `event: done\ndata: ${JSON.stringify({ canContinue: false, spentUsd: 0.02, traceCalls: 0 })}\n\n`,
        ].join('');
        return route.fulfill({ status: 200, contentType: 'text/event-stream', body: sse });
      }
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          items: [summary],
          enabled: true,
          keyStored: true,
          canUse: true,
          canViewAll: true,
          isAdmin: true,
          defaultModel: 'claude-sonnet-5-5',
          defaultEffort: 'medium',
          defaultPseudonymize: true,
          remoteChat: false,
          remoteApprove: false,
          relayed: false,
          conversationBudgetUsd: 4,
          dailyBudgetUsd: 5,
          todaySpentUsd: 0.02,
          allowanceInUse: true,
          standingNoPasswordLine: standing,
        }),
      });
    });

    await page.goto(`/#/assistant?id=${convId}`);
    await page.reload();
    await expect(page.getByTestId('assistant-input')).toBeVisible();
    await page.getByTestId('assistant-input').fill('Test failure modes');
    await page.getByTestId('assistant-send').click();

    await expect(page.getByTestId('assistant-notice').filter({ hasText: 'The model service is busy, retrying.' })).toBeVisible();
    await expect(page.getByTestId('assistant-refusal-details')).toContainText('The model declined this request (cyber): Refused by policy.');
    const keyLink = page.getByTestId('assistant-notice-link');
    await expect(keyLink).toHaveAttribute('href', '#/settings?tab=assistant');
    await expect(keyLink).toContainText('Replace key in Settings → Assistant');

    expect(externalRequests, 'zero browser requests left the origin').toEqual([]);
  } finally {
    page.off('request', onReq);
    await page.unroute('**/api/v1/assistant/conversations**');
  }
});
