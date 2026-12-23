// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: AGT-901, AGT-903, API-913 (T59.3 AC1, AC2, AC5, AC7; ADR-1149; design §§7.3, 10.2, 10.4, 11)
// — Playwright E2E coverage for the lazy `#/assistant` page: unavailable state & help topics against
// the real server, mocked conversation flow (reads, question card + standing no-password line,
// finding with dropped evidence, What was sent), safe Markdown renderer with zero external requests
// (AC7 network log), and admin read-only / Continue / Stop controls.
import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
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
