// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-908 (T42.5 AC 9, ADR-1224) — the card of the key that linked computers know a node by. It is there only when
// the node serves its API over TLS itself, so the tests start a node of their own that does.
import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { spawn, type ChildProcess } from 'node:child_process';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { E2E_ROOT, portOf } from './ports';

test.describe.configure({ mode: 'serial' });

const BIN = process.env.WRENDNS_BIN ?? resolve(import.meta.dirname, '../../../target/debug/wrendns');
const PORT = portOf('links');
const NODE = `https://127.0.0.1:${PORT}`;
const DIR = resolve(E2E_ROOT, 'api-key');
const PIN = /^sha256\/[A-Za-z0-9+/]{43}=$/;

let proc: ChildProcess | undefined;
let log = '';
let ctx: BrowserContext;
let page: Page;
const problems: string[] = [];

test.beforeAll(async ({ browser }) => {
  rmSync(DIR, { recursive: true, force: true });
  mkdirSync(resolve(DIR, 'data'), { recursive: true });
  const cfg = resolve(DIR, 'wrendns.toml');
  writeFileSync(
    cfg,
    `[node]
data_dir = "${resolve(DIR, 'data')}"
name = "key-dns"

[[listen]]
proto = "udp"
addr = "127.0.0.1:${PORT}"

[[upstream]]
name = "nowhere"
url = "udp://127.0.0.1:9"

[[upstream_group]]
name = "default"
members = ["nowhere"]

[api]
listen = "127.0.0.1:${PORT}"
tls = { self_signed = true }
`,
  );
  proc = spawn(BIN, ['run', '-c', cfg], { stdio: ['ignore', 'pipe', 'pipe'] });
  proc.stdout?.on('data', (d) => (log += d));
  proc.stderr?.on('data', (d) => (log += d));
  // The health probe is the one path that is answered over plain HTTP too.
  await expect.poll(() => fetch(`http://127.0.0.1:${PORT}/livez`).then((r) => r.ok, () => log.slice(-2000)), { timeout: 20_000 }).toBe(true);
  ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  page = await ctx.newPage();
  page.on('pageerror', (e) => problems.push(`page error: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error' && !/status of (40[0134]|409|422|429|503) \(/.test(m.text())) problems.push(`console: ${m.text()} ${m.location().url}`);
  });
  await page.goto(NODE);
  await expect(page.getByRole('heading', { name: 'Welcome to WrenDNS' })).toBeVisible({ timeout: 30_000 });
  await page.getByLabel('Setup token').fill(readFileSync(resolve(DIR, 'data/setup-token'), 'utf8').trim());
  await page.getByLabel('Admin username').fill('admin');
  await page.getByLabel('Password (at least 10 characters)').fill('correct horse battery');
  await page.getByLabel('Repeat password').fill('correct horse battery');
  await page.getByRole('button', { name: 'Create admin and sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });
});

test.afterEach(async () => {
  expect(problems, 'no page errors or CSP violations').toEqual([]);
});

test.afterAll(async () => {
  await ctx?.close();
  proc?.kill('SIGTERM');
});

const pinIn = async (id: string) => (await page.getByTestId(id).locator('code').innerText()).trim();

test('api_908 the next key is announced and taken back', async () => {
  await page.goto(`${NODE}/#/settings?tab=system`);
  const card = page.getByTestId('api-key');
  await expect(card).toContainText('A linked computer accepts key-dns by this key');
  const used = await pinIn('api-key-pin');
  expect(used).toMatch(PIN);

  // It asks first, and says what happens to a computer that stays away.
  await card.getByRole('button', { name: 'Change the key…' }).click();
  await expect(card).toContainText('A computer that does not connect in that time needs a new link');
  await card.getByRole('button', { name: 'Announce a new key' }).click();
  const next = card.getByTestId('api-key-next');
  await expect(next).toContainText('30 days after that');
  const pin = await pinIn('api-key-next-pin');
  expect(pin).toMatch(PIN);
  expect(pin).not.toBe(used);
  // The key in use is the same as before, and the private one is in no answer.
  expect(await pinIn('api-key-pin')).toBe(used);
  const raw = await page.evaluate(async () => (await fetch('/api/v1/api-key')).text());
  expect(raw).not.toContain('PRIVATE');
  await next.getByRole('button', { name: 'Keep the key in use instead' }).click();
  await expect(next).toHaveCount(0);
  await expect(card.getByRole('button', { name: 'Change the key…' })).toBeVisible();
});

test('api_908 the key of an own certificate is announced', async () => {
  const card = page.getByTestId('api-key');
  await card.getByText('Announce the key of your own certificate').click();
  const box = card.getByRole('textbox');
  await box.fill('not a pin');
  await card.getByRole('button', { name: 'Announce it' }).click();
  await expect(card.getByRole('alert')).toContainText('sha256/');
  // By its certificate: the node's own one stands for it here, so the pin is known.
  await box.fill(readFileSync(resolve(DIR, 'data/api-tls/cert.pem'), 'utf8'));
  await card.getByRole('button', { name: 'Announce it' }).click();
  await expect(card.getByTestId('api-key-announced')).toContainText('Announced, and in use');
  await card.getByTestId('api-key-announced').getByRole('button', { name: 'Take it back' }).click();
  await expect(card.getByTestId('api-key-announced')).toHaveCount(0);
});

test('api_908 a key that was not announced warns', async () => {
  // The certificate is set in the configuration file only, so the answer is changed on its way.
  await page.route('**/api/v1/api-key', async (r) => {
    const answer = await r.fetch();
    const body = await answer.json();
    await r.fulfill({ response: answer, json: { ...body, source: 'own', told: false, unannounced: { pin: body.pin, since: '2026-12-25T00:00:00Z' } } });
  });
  await page.reload();
  const warning = page.getByTestId('api-key-warning');
  await expect(warning).toContainText('was not announced');
  await expect(warning).toContainText('Put the earlier certificate back, announce the new key here');
  await expect(page.getByTestId('api-key')).toContainText('check it by its chain');
  await expect(page.getByRole('button', { name: 'Change the key…' })).toHaveCount(0);
  await page.unrouteAll();
});
