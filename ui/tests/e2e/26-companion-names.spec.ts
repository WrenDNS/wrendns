// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-917, API-906 (ADR-1237, T31.34) — Settings → Companions: approving a companion that sets its own
// DNS names, and the list. A companion's request needs the node's own HTTPS and an address of the home,
// which this suite's node on 127.0.0.1 doesn't have; so a small stand-in plays the node's answers here (the
// node's side is tested in crates/wrendns/src/name_grants/tests.rs). What needs no companion runs against
// the real server: a home without a domain, the window, and a wrong code.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, test, type BrowserContext, type Page, type Route } from '@playwright/test';
import { minutes, needsYou, stateOf } from '../../src/lib/companion-names';
import { E2E_ROOT } from './ports';
import { signInSent } from './signin';

test.describe.configure({ mode: 'serial' });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const CODE = 'K7QD-9MXA';
const NAME = '<img src=x onerror=alert(1)> Films';

let ctx: BrowserContext;
let page: Page;
let csrf = '';

type Json = Record<string, any>;
const iso = (ago: number) => new Date(Date.now() - ago * 1000).toISOString();
const grant = (over: Json = {}): Json => ({
  id: 'films-app',
  displayName: 'Films',
  label: 'films',
  names: ['films.home.example.net', '_films-app._tcp.home.example.net', '_films-app._udp.home.example.net'],
  state: 'active',
  records: { addresses: ['192.0.2.80'], ttl: 60 },
  mac: '02:00:5e:10:00:01',
  key: '0123456789abcdef',
  approved: iso(86_400),
  approvedBy: 'admin',
  lastHeard: iso(120),
  quiet: false,
  askFirst: false,
  onHold: false,
  newKeyWanted: false,
  companion: false,
  ...over,
});

/** The node's answers, and every request that came with the password it had. */
class Node {
  grants: Json[] = [];
  unreadable: string[] = [];
  open = false;
  only: string | undefined;
  full = false;
  preview: Json = {};
  /** On a replica the primary's password check comes first. */
  replica = false;
  sent: { method: string; path: string; body: Json | null; password?: string }[] = [];

  window(): Json {
    return { open: this.open, secondsLeft: this.open ? 590 : 0, only: this.only, requests: 1, ready: 1, maxRequests: 8, full: this.full, wrongCodes: 0 };
  }

  async answer(route: Route) {
    const r = route.request();
    const path = new URL(r.url()).pathname.replace('/api/v1/name-grants', '');
    const method = r.method();
    const body = r.postData() ? (JSON.parse(r.postData()!) as Json) : null;
    const no = (status: number, code: string, detail: string, more: Json = {}) =>
      route.fulfill({ status, contentType: 'application/problem+json', body: JSON.stringify({ type: 'about:blank', title: 't', status, code, detail, ...more }) });
    if (method === 'GET') {
      return route.fulfill({
        json: { zone: 'home.example.net', window: this.window(), grants: this.grants, unreadable: this.unreadable, max: 16, passwordNeeded: this.replica },
      });
    }
    const header = r.headers()['x-wrendns-password'];
    const password = header === undefined ? undefined : Buffer.from(header, 'base64').toString('utf8');
    this.sent.push({ method, path, body, password });
    const gives = method === 'PATCH' || (method === 'POST' && !['/refuse', '/window/clear'].includes(path));
    if (this.replica && gives && password !== ADMIN.pass) return no(403, 'password_required', 'your password', { reason: password === undefined ? 'missing' : 'wrong' });
    if (path === '/window') {
      this.open = method === 'POST';
      this.only = body?.only;
      this.full = false;
      return route.fulfill({ json: this.window() });
    }
    if (path === '/window/clear') {
      this.full = false;
      return route.fulfill({ json: this.window() });
    }
    if (path === '/match' || path === '/approve') {
      // As the server reads it: any case, spaces, and with or without the hyphen.
      const code = String(body?.code).replace(/[\s-]/g, '').toUpperCase();
      if (code.length !== 8) return no(400, 'invalid_parameter', 'a code has 8 letters and digits, like K7QD-9MXA', { field: 'code' });
      if (code !== CODE.replace('-', '')) return no(404, 'not_found', 'no companion that waits shows this code', { hint: "Read the code again in the companion's own log." });
    }
    if (path === '/match') {
      const label = body?.label ?? 'films';
      const taken = label === 'nas';
      return route.fulfill({
        json: {
          ...this.preview,
          label,
          names: [`${label}.home.example.net`, ...this.preview.names.slice(1)],
          obstacles: taken ? [{ kind: 'label', subject: 'nas', text: 'this label has a meaning of its own in a network; choose another one' }] : undefined,
        },
      });
    }
    if (path === '/approve') {
      const g = grant({ state: 'unused', records: undefined, lastHeard: undefined, displayName: this.preview.displayName, label: body?.label, reads: body?.reads });
      this.grants = [...this.grants.filter((x) => x.id !== g.id), g];
      return route.fulfill({ json: g });
    }
    if (path === '/refuse') return route.fulfill({ json: this.window() });
    if (path === '/confirm') {
      for (const g of this.grants) if (body?.ids.includes(g.id)) g.onHold = false;
      return route.fulfill({ json: this.grants.filter((g) => body?.ids.includes(g.id)) });
    }
    const id = path.split('/')[1];
    const g = this.grants.find((x) => x.id === id);
    if (method === 'DELETE') {
      this.grants = this.grants.filter((x) => x.id !== id);
      this.unreadable = this.unreadable.filter((x) => x !== id);
      return route.fulfill({ status: 204 });
    }
    if (!g) return no(404, 'not_found', 'no such grant');
    if (path.endsWith('/address')) {
      if (body?.accept) g.records = { addresses: g.waiting.addresses, ttl: 60 };
      delete g.waiting;
    } else {
      if (body?.reads) g.reads = body.reads;
      if (body?.askFirst !== undefined) g.askFirst = body.askFirst;
      if (body?.newKey) g.newKeyWanted = true;
      if (body?.seen) delete g.findings;
    }
    return route.fulfill({ json: g });
  }
}

const preview = (over: Json = {}): Json => ({
  requestId: 'r1',
  id: 'films-app',
  displayName: NAME,
  label: 'films',
  address: '192.0.2.80',
  mac: '02:00:5e:10:00:01',
  macConfirmed: false,
  deviceName: 'films-box',
  node: 'pi-01',
  names: grant().names,
  replaces: false,
  companion: false,
  managedRecordEnds: false,
  reads: ['devices', 'home_assistant'],
  expires: iso(-500),
  ...over,
});

async function stand(over: Partial<Node> = {}): Promise<Node> {
  const n = Object.assign(new Node(), { preview: preview() }, over);
  await page.route(/\/api\/v1\/name-grants(\/|$|\?)/, (r) => n.answer(r));
  await page.goto('/#/settings?tab=account');
  await page.goto('/#/settings?tab=companions');
  await expect(card().getByTestId('names-open').or(card().getByTestId('names-window'))).toBeVisible();
  return n;
}
const card = () => page.getByTestId('names-card');
const row = (id: string) => card().getByTestId(`names-row-${id}`);

/** Opens the window and types the code as a person would. */
async function look(typed = ' k7qd 9mxa ') {
  await card().getByTestId('names-open').click();
  await expect(card().getByTestId('names-window')).toBeVisible();
  await card().getByTestId('names-code').fill(typed);
  await page.keyboard.press('Enter');
}

test.beforeAll(async ({ browser }) => {
  ctx = await browser.newContext();
  page = await ctx.newPage();
  page.on('dialog', (d) => {
    throw new Error(`a dialog opened: ${d.message()}`);
  });
  await page.goto('/');
  const welcome = page.getByRole('heading', { name: 'Welcome to WrenDNS' });
  await expect(welcome.or(page.getByRole('heading', { name: 'Sign in' }))).toBeVisible({ timeout: 30_000 });
  if (await welcome.isVisible()) {
    await page.getByLabel('Setup token').fill(readFileSync(resolve(E2E_ROOT, 'data/setup-token'), 'utf8').trim());
    await page.getByLabel('Admin username').fill(ADMIN.user);
    await page.getByLabel('Password (at least 10 characters)').fill(ADMIN.pass);
    await page.getByLabel('Repeat password').fill(ADMIN.pass);
    await page.getByRole('button', { name: 'Create admin and sign in' }).click();
  } else {
    await signInSent(page, ADMIN.user, ADMIN.pass);
  }
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });
  csrf = (await (await page.request.get('/api/v1/auth/status')).json()).csrfToken as string;
});

test.afterEach(() => page.unrouteAll({ behavior: 'wait' }));
test.afterAll(() => ctx?.close());

test('api_917 the words for a state, and the countdown in minutes', () => {
  const word = (over: Json) => stateOf(grant(over) as never).word;
  expect([word({}), word({ quiet: true }), word({ onHold: true, state: 'silent' }), word({ state: 'silent' }), word({ state: 'a_later_one' })]).toEqual([
    'Answered',
    'Silent',
    'Confirm',
    'Not answered',
    'Not answered',
  ]);
  expect([needsYou(grant() as never), needsYou(grant({ onHold: true }) as never), needsYou(grant({ findings: [] }) as never)]).toEqual([false, true, false]);
  expect([minutes(600), minutes(65), minutes(9)]).toEqual(['10:00', '1:05', '0:09']);
});

test('api_917 the real server: without a domain the page leads to it; with one the window opens and a wrong code is told', async () => {
  const headers = { 'x-csrf-token': csrf };
  const settings = '/api/v1/local-settings/default';
  await page.goto('/#/settings?tab=companions');
  await expect(card().getByTestId('names-blocked').getByRole('link')).toHaveAttribute('href', '#/local-dns');
  await expect(card().getByTestId('names-open')).toBeDisabled();
  expect((await page.request.put(settings, { headers, data: { device_domain: 'home.example.net' } })).status()).toBeLessThan(300);
  try {
    await page.reload();
    await expect(card().getByTestId('names-open')).toBeEnabled({ timeout: 15_000 });
    await look('0000-0000');
    await expect(card().getByTestId('names-left')).toContainText(/^(10:00|9:\d\d) left$/);
    await expect(card().getByTestId('names-window')).toContainText('no companion that waits shows this code');
    await card().getByTestId('names-close').click();
    await expect(card().getByTestId('names-window')).toHaveCount(0);
    expect((await (await page.request.get('/api/v1/name-grants')).json()).window.open).toBe(false);
  } finally {
    await page.request.delete(settings, { headers });
  }
});

test('api_917 approve: the code, the preview as text only, both reads ticked, and the names', async () => {
  const n = await stand();
  await look('hello');
  await expect(card().getByTestId('names-window').getByRole('alert')).toContainText('a code has 8 letters and digits');
  await card().getByTestId('names-code').fill('0000 0000');
  await page.keyboard.press('Enter');
  await expect(card().getByTestId('names-window').getByRole('alert')).toContainText('no companion that waits shows this code');

  await card().getByTestId('names-code').fill('k7qd9mxa');
  await page.keyboard.press('Enter');
  const heading = card().getByTestId('names-preview');
  await expect(heading).toBeFocused();
  await expect(heading).toContainText(NAME);
  await expect(card().locator('img')).toHaveCount(0);
  const win = card().getByTestId('names-window');
  await expect(win).toContainText("WrenDNS can't check who this is");
  await expect(win).toContainText('Compare them with the ones beside the code');
  await expect(card().getByTestId('names-facts')).toContainText('192.0.2.80');
  await expect(card().getByTestId('names-facts')).toContainText('02:00:5e:10:00:01 (stated by the companion');
  await expect(card().getByTestId('names-exact').getByRole('listitem')).toHaveCount(3);
  await expect(card().getByTestId('names-read-devices')).toBeChecked();
  await expect(card().getByTestId('names-read-home_assistant')).toBeChecked();
  await expect(card().getByTestId('names-as-link')).not.toBeChecked();

  // Another name has to be checked first, and what stands in the way is said in words.
  await card().getByTestId('names-label').fill('nas');
  await expect(card().getByTestId('names-approve')).toBeDisabled();
  await card().getByTestId('names-check').click();
  await expect(card().getByTestId('names-obstacles')).toContainText('has a meaning of its own');
  await expect(card().getByTestId('names-approve')).toBeDisabled();
  await card().getByTestId('names-label').fill('Cinema');
  await page.keyboard.press('Enter');
  await expect(card().getByTestId('names-exact')).toContainText('cinema.home.example.net');
  await card().getByTestId('names-approve').click();
  await expect(card().getByTestId('names-done')).toContainText('is approved');
  expect(n.sent.at(-1)?.body).toEqual({ code: 'k7qd9mxa', label: 'cinema', replace: false, sameApp: false, findable: true, reads: ['devices', 'home_assistant'] });
  await expect(row('films-app').getByTestId('names-state')).toHaveText('Approved');
  await expect(page.getByTestId('companion-add-form')).toHaveCount(0);
});

test('api_917 an unticked read is not given, and can be given and taken later', async () => {
  const n = await stand();
  await look();
  await card().getByTestId('names-read-home_assistant').uncheck();
  await card().getByTestId('names-approve').click();
  await expect(row('films-app').getByTestId('names-facts')).toContainText('devices of its clients');
  expect(n.sent.at(-1)?.body?.reads).toEqual(['devices']);
  await row('films-app').getByTestId('names-may').click();
  await expect(row('films-app').getByTestId('names-read-devices')).toBeChecked();
  const ha = row('films-app').getByTestId('names-read-home_assistant');
  await expect(ha).not.toBeChecked();
  await ha.click();
  await expect(ha).toBeChecked();
  expect(n.sent.at(-1)?.body).toEqual({ reads: ['devices', 'home_assistant'] });
  await row('films-app').getByTestId('names-read-devices').click();
  await expect(row('films-app').getByTestId('names-read-devices')).not.toBeChecked();
  expect(n.sent.at(-1)?.body).toEqual({ reads: ['home_assistant'] });
});

test('api_917 a replaced companion and a registered one have to be confirmed', async () => {
  const n = await stand({ preview: preview({ replaces: true, companion: true, managedRecordEnds: true, reads: undefined }), grants: [grant()] });
  await look();
  const approve = card().getByTestId('names-approve');
  await expect(approve).toBeDisabled();
  await expect(card().getByTestId('names-window').getByTestId('names-read-devices')).toHaveCount(0);
  await expect(card().getByTestId('names-as-link'), 'it has an entry').toHaveCount(0);
  await card().getByTestId('names-replace').check();
  await expect(approve).toBeDisabled();
  await card().getByTestId('names-same-app').check();
  await approve.click();
  await expect(card().getByTestId('names-done')).toBeVisible();
  expect(n.sent.at(-1)?.body).toEqual({ code: ' k7qd 9mxa ', label: 'films', replace: true, sameApp: true, findable: true });
});

test('api_917 reached at another address: both are shown, and nothing is approved without the box', async () => {
  const two = preview({ address: '192.0.2.41', mac: undefined, callsFrom: '192.0.2.10', callsFromDeviceName: 'Office PC', deviceName: undefined, reads: undefined });
  const n = await stand({ preview: two });
  await look();
  await expect(card().getByTestId('names-two-addresses')).toContainText('It calls from 192.0.2.10 (Office PC) and asks to be reached at 192.0.2.41.');
  await expect(card().getByTestId('names-window')).toContainText("isn't part of the code");
  await expect(card().getByTestId('names-window')).toContainText('every device behind it. A call from another address waits for you');
  const box = card().getByTestId('names-separate-address');
  await expect(box).not.toBeChecked();
  await expect(card().getByTestId('names-approve')).toBeDisabled();
  await box.check();
  await card().getByTestId('names-approve').click();
  await expect(card().getByTestId('names-done')).toContainText('is approved');
  expect(n.sent.at(-1)?.body?.separateAddress).toBe(true);
});

test('api_917 a new pair waits, and accepting it says where it calls from', async () => {
  const before = { callsFromBefore: '192.0.2.10', addressBefore: '192.0.2.41' };
  const waiting = { addresses: ['192.0.2.42'], callsFrom: '192.0.2.11', callsFromDeviceName: 'Lab PC', ...before, at: iso(60) };
  const n = await stand({ grants: [grant({ callsFrom: '192.0.2.10', records: { addresses: ['192.0.2.41'], ttl: 60 }, waiting })] });
  await expect(row('films-app').getByTestId('names-facts')).toContainText('192.0.2.10');
  const notice = row('films-app').getByTestId('names-waiting');
  await expect(notice).toContainText('Both of its addresses changed:');
  await expect(notice).toContainText('calls from 192.0.2.11 (Lab PC), not 192.0.2.10; reached at 192.0.2.42, not 192.0.2.41');
  await row('films-app').getByRole('button', { name: 'Accept the new address' }).click();
  await expect(row('films-app').getByTestId('names-waiting')).toHaveCount(0);
  expect(n.sent.at(-1)?.body).toEqual({ addresses: ['192.0.2.42'], callsFrom: '192.0.2.11', accept: true });
});

test('api_917 the menu entry goes on as a guarded change of its own', async () => {
  await stand();
  await look();
  await card().getByTestId('names-as-link').check();
  await card().getByTestId('names-approve').click();
  const form = page.getByTestId('companion-add-form');
  await expect(form).toBeFocused();
  await expect(form.getByTestId('companion-from-approval')).toBeVisible();
  await expect(form.getByTestId('companion-link')).toBeChecked();
  await expect(form.getByTestId('companion-id')).toHaveValue('films-app');
  await expect(form.getByTestId('companion-upstream')).toHaveValue('https://films.home.example.net');
  await expect(form.getByTestId('companion-address')).toHaveValue('192.0.2.80');
  // The real server judges it: nothing is made before the phrase.
  await form.getByTestId('companion-label').fill('Films');
  await form.getByRole('button', { name: 'Review registration' }).click();
  await expect(form.getByTestId('guarded-effect')).toContainText('only a link');
  expect((await (await page.request.get('/api/v1/companions')).json()).companions.filter((c: Json) => c.id === 'films-app')).toHaveLength(0);
});

test('api_917 full: clear the requests, or take only one device; refuse one', async () => {
  const n = await stand({ open: true, full: true });
  await expect(card().getByTestId('names-full')).toContainText('Full.');
  await card().getByTestId('names-clear').click();
  await expect(card().getByTestId('names-full')).toHaveCount(0);
  await card().getByTestId('names-only').click();
  await card().getByTestId('names-only-address').fill('192.0.2.80');
  await card().getByTestId('names-only-go').click();
  await expect(card().getByTestId('names-only-set')).toContainText('192.0.2.80');
  expect(n.sent.at(-1)?.body).toEqual({ only: '192.0.2.80' });
  await card().getByTestId('names-code').fill(CODE);
  await card().getByTestId('names-look').click();
  await card().getByTestId('names-refuse').click();
  await expect(card().getByTestId('names-code')).toBeVisible();
  expect(n.sent.at(-1)).toMatchObject({ path: '/refuse', body: { requestId: 'r1' } });
});

test('api_917 the list: what needs you is first, and each decision', async () => {
  const waiting = { addresses: ['192.0.2.90'], mac: '02:00:5e:10:00:02', at: iso(60) };
  const findings = [{ kind: 'new_machine', at: iso(60), text: 'a new address and a new MAC at once' }];
  const n = await stand({
    grants: [
      grant({ id: 'a-quiet', displayName: 'A quiet one', quiet: true }),
      grant({ id: 'music', displayName: 'Music', waiting, findings, askFirst: true }),
      grant({ id: 'old-one', displayName: 'Old one', onHold: true }),
      grant({ id: 'lost', displayName: 'Lost', state: 'address_lost' }),
    ],
    unreadable: ['broken'],
  });
  await expect(card().locator('[data-testid^="names-row-"]').first()).toHaveAttribute('data-testid', 'names-row-music');
  await expect(row('a-quiet').getByTestId('names-state')).toHaveText('Silent');
  await expect(row('lost').getByTestId('names-state')).toHaveText('Not answered');
  await expect(row('music').getByTestId('names-facts')).toContainText('ago');

  await row('music').getByRole('button', { name: 'Accept the new address' }).click();
  await expect(row('music').getByTestId('names-waiting')).toHaveCount(0);
  expect(n.sent.at(-1)?.body).toEqual({ addresses: ['192.0.2.90'], accept: true });
  await row('music').getByRole('button', { name: 'I have seen this' }).click();
  await expect(row('music').getByTestId('names-finding-0')).toHaveCount(0);
  await row('music').getByTestId('names-may').click();
  await row('music').getByTestId('names-ask-first').click();
  await expect(row('music').getByTestId('names-ask-first')).not.toBeChecked();
  await row('music').getByTestId('names-new-key').click();
  await expect(row('music').getByTestId('names-new-key')).toBeDisabled();
  await row('old-one').getByTestId('names-confirm').click();
  await expect(card().getByTestId('names-held')).toHaveCount(0);

  // Two clicks, and one that keeps it.
  await row('music').getByTestId('names-remove').click();
  await row('music').getByTestId('names-remove-ask').getByRole('button', { name: 'Keep' }).click();
  expect(n.sent.filter((s) => s.method === 'DELETE')).toHaveLength(0);
  await row('music').getByTestId('names-remove').click();
  await row('music').getByTestId('names-remove-go').click();
  await expect(card().getByTestId('names-row-music')).toHaveCount(0);
  await card().getByTestId('names-unreadable-broken').getByRole('button', { name: 'Remove broken' }).click();
  await card().getByTestId('names-unreadable-broken').getByTestId('names-remove-go').click();
  await expect(card().getByTestId('names-unreadable-broken')).toHaveCount(0);
});

test('api_917 on a replica the password is asked once, a wrong one asks again, and it is not kept in the browser', async () => {
  const n = await stand({ replica: true, grants: [grant()] });
  await card().getByTestId('names-open').click();
  await expect(page.getByTestId('password-prompt-what')).toHaveText('Approve a companion that sets its own DNS names');
  await page.getByTestId('password-prompt-input').fill('not it');
  await page.getByTestId('password-prompt-ok').click();
  await expect(page.getByTestId('password-prompt-error')).toContainText('The password is wrong');
  await page.getByTestId('password-prompt-input').fill(ADMIN.pass);
  await page.getByTestId('password-prompt-ok').click();
  await expect(card().getByTestId('names-window')).toBeVisible();
  await card().getByTestId('names-code').fill(CODE);
  await page.keyboard.press('Enter');
  await expect(card().getByTestId('names-preview')).toBeVisible();
  await expect(page.getByTestId('password-prompt')).toBeHidden();
  await card().getByTestId('names-approve').click();
  await expect(card().getByTestId('names-done')).toBeVisible();
  // Taking away needs none, so none is sent.
  await row('films-app').getByTestId('names-remove').click();
  await row('films-app').getByTestId('names-remove-go').click();
  await expect(card().getByTestId('names-empty')).toBeVisible();
  expect(n.sent.map((s) => [s.path, s.password])).toEqual([
    ['/window', undefined],
    ['/window', 'not it'],
    ['/window', ADMIN.pass],
    ['/match', ADMIN.pass],
    ['/approve', ADMIN.pass],
    ['/films-app', undefined],
  ]);
  const stored = await page.evaluate(() => JSON.stringify([{ ...localStorage }, { ...sessionStorage }]));
  expect(stored).not.toContain(ADMIN.pass);
  // Another page forgets it.
  n.open = false;
  await page.goto('/#/settings?tab=account');
  await page.goto('/#/settings?tab=companions');
  await card().getByTestId('names-open').click();
  await expect(page.getByTestId('password-prompt')).toBeVisible();
  await page.getByTestId('password-prompt-cancel').click();
  await expect(card().getByRole('alert')).toContainText('Not confirmed with your password');
});

test('api_917 narrow screens: nothing is wider than the page', async () => {
  const size = page.viewportSize()!;
  await page.setViewportSize({ width: 360, height: 740 });
  try {
    await stand({ grants: [grant({ displayName: 'A companion with a rather long name for its card', findings: [{ kind: 'in_use', at: iso(5), text: 'two copies' }] })] });
    await look();
    await expect(card().getByTestId('names-preview')).toBeVisible();
    const wide = await card().evaluate((el) => el.scrollWidth - el.clientWidth);
    expect(wide).toBeLessThanOrEqual(1);
  } finally {
    await page.setViewportSize(size);
  }
});
