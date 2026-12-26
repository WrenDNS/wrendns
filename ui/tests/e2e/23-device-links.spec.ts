// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-909, API-907 (T42.4, ADR-1123, ADR-1222) — the Links card of a device. The tests start a node of their own,
// because a link needs an https:// address: this one has a public_url and trusts a proxy on this machine, and a call that
// says `X-Forwarded-Proto: https` stands for one through that proxy. The test plays the app on the computer.
import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { spawn, type ChildProcess } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { E2E_ROOT, portOf } from './ports';

test.describe.configure({ mode: 'serial' });

const BIN = process.env.WRENDNS_BIN ?? resolve(import.meta.dirname, '../../../target/debug/wrendns');
const NODE = `http://127.0.0.1:${portOf('links')}`;
const DIR = resolve(E2E_ROOT, 'links');
const ADMIN = { user: 'admin', pass: 'correct horse battery' };

let proc: ChildProcess | undefined;
let log = '';
let ctx: BrowserContext;
let page: Page;
const problems: string[] = [];

/** One API call as the signed-in page. */
const api = (method: string, path: string, body?: unknown) =>
  page.evaluate(
    async ([m, p, b]) => {
      const me = await (await fetch('/api/v1/auth/status')).json();
      const r = await fetch(`/api/v1${p}`, {
        method: m as string,
        headers: { 'content-type': 'application/json', 'x-csrf-token': me.csrfToken ?? '' },
        body: b === null ? undefined : JSON.stringify(b),
      });
      return { status: r.status, json: await r.json().catch(() => null) };
    },
    [method, path, body ?? null] as const,
  );

const install = () => randomBytes(18).toString('base64url');

/** What the app shows on its screen: the first 40 bits of the install ID's SHA-256, in base32. */
function fingerprint(id: string): string {
  const abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const h = createHash('sha256').update(id).digest();
  let bits = 0n;
  for (const b of h.subarray(0, 5)) bits = (bits << 8n) | BigInt(b);
  const s = Array.from({ length: 8 }, (_, i) => abc[Number((bits >> BigInt(35 - 5 * i)) & 31n)]).join('');
  return `${s.slice(0, 4)}-${s.slice(4)}`;
}

/** The app uses the code in a link string, through the TLS proxy. */
async function redeem(linkString: string, id: string) {
  const [, version, data] = linkString.split(':');
  expect(version).toBe('1');
  const { api: origins, code } = JSON.parse(Buffer.from(data, 'base64url').toString());
  expect(origins).toContain('https://dns.example.test');
  const r = await fetch(`${NODE}/api/v1/auth/link`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-forwarded-proto': 'https' },
    body: JSON.stringify({ code, installId: id, appVersion: '0.1.0', os: { family: 'windows', version: '11' }, hostName: 'STUDY-PC', osAccount: 'sam' }),
  });
  expect(r.status).toBe(200);
  return (await r.json()).token as string;
}

const unlink = (token: string, proxied = true) =>
  fetch(`${NODE}/api/v1/self`, {
    method: 'DELETE',
    headers: { authorization: `Bearer ${token}`, ...(proxied ? { 'x-forwarded-proto': 'https' } : {}) },
  });

async function device(name: string, match: string, fixed = false) {
  const r = await api('PUT', `/clients/${encodeURIComponent(name)}`, { match: [match], fixed: fixed ? [match] : [] });
  expect(r.status, JSON.stringify(r.json)).toBe(200);
}

async function open(name: string) {
  await page.goto(`${NODE}/#/clients?tab=devices`);
  await page.reload();
  await page.getByRole('button', { name: `Links of ${name}` }).click();
  return page.getByTestId('device-links');
}

type Answers = { child?: boolean; shared?: boolean; childUse?: boolean; mayStop?: boolean };

/** Makes a link in the open panel and gives its link string. */
async function make(label: string, a: Answers) {
  const panel = page.getByTestId('device-links');
  await panel.getByRole('button', { name: 'Link a profile' }).click();
  const form = panel.getByTestId('device-link-form');
  await form.getByRole('textbox', { name: 'Profile' }).fill(label);
  const say = (q: string, yes: boolean) => form.getByRole('group', { name: q }).getByRole('button', { name: yes ? 'Yes' : 'No' }).click();
  const submit = form.getByRole('button', { name: 'Make the link' });
  // No question has a default.
  await expect(submit).toBeDisabled();
  await say("Is this a child's profile?", a.child ?? false);
  if (a.shared !== undefined) {
    await expect(submit).toBeDisabled();
    await say('Does more than one person use this computer?', a.shared);
    await say('Does a child use this computer?', a.childUse ?? false);
  }
  if (a.mayStop) await form.getByLabel('The user may stop the DNS part').check();
  await submit.click();
  const shown = panel.getByTestId('device-link-string');
  await expect(shown).toContainText('Send it to the computer');
  await expect(shown).toContainText('trusted_proxies');
  return (await shown.locator('code').first().innerText()).trim();
}

const row = (label: string) => page.getByTestId('device-link').filter({ hasText: label });

test.beforeAll(async ({ browser }) => {
  rmSync(DIR, { recursive: true, force: true });
  mkdirSync(resolve(DIR, 'data'), { recursive: true });
  const cfg = resolve(DIR, 'wrendns.toml');
  writeFileSync(
    cfg,
    `[node]
data_dir = "${resolve(DIR, 'data')}"
name = "links-dns"

[[listen]]
proto = "udp"
addr = "127.0.0.1:${portOf('links')}"

[[upstream]]
name = "nowhere"
url = "udp://127.0.0.1:9"

[[upstream_group]]
name = "default"
members = ["nowhere"]

[api]
listen = "127.0.0.1:${portOf('links')}"
public_url = "https://dns.example.test"
trusted_proxies = ["127.0.0.1/32"]
`,
  );
  proc = spawn(BIN, ['run', '-c', cfg], { stdio: ['ignore', 'pipe', 'pipe'] });
  proc.stdout?.on('data', (d) => (log += d));
  proc.stderr?.on('data', (d) => (log += d));
  await expect.poll(() => fetch(`${NODE}/livez`).then((r) => r.ok, () => log.slice(-2000)), { timeout: 20_000 }).toBe(true);

  ctx = await browser.newContext();
  page = await ctx.newPage();
  page.on('pageerror', (e) => problems.push(`page error: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error' && !/status of (40[0134]|409|422|429|503) \(/.test(m.text())) {
      problems.push(`console: ${m.text()} ${m.location().url}`);
    }
  });
  await page.goto(NODE);
  await expect(page.getByRole('heading', { name: 'Welcome to WrenDNS' })).toBeVisible({ timeout: 30_000 });
  await page.getByLabel('Setup token').fill(readFileSync(resolve(DIR, 'data/setup-token'), 'utf8').trim());
  await page.getByLabel('Admin username').fill(ADMIN.user);
  await page.getByLabel('Password (at least 10 characters)').fill(ADMIN.pass);
  await page.getByLabel('Repeat password').fill(ADMIN.pass);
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

test('api_909 link a profile and confirm with the fingerprint', async () => {
  await device('Study PC', '127.0.0.1', true);
  const panel = await open('Study PC');
  await expect(panel.getByText('This device has no link.')).toBeVisible();
  const line = await make("Sam's account", { shared: false });
  expect(line).toMatch(/^wrendns-link:1:[A-Za-z0-9_-]+$/);
  await expect(row("Sam's account")).toContainText('code not used yet');

  // The app uses the code: the open page shows it by itself.
  const id = install();
  await redeem(line, id);
  const l = row("Sam's account");
  const pending = l.getByTestId('device-link-pending');
  await expect(pending).toContainText('Confirm only if the app showing a fingerprint on the computer you made this link for (Study PC, Sam\'s account) is waiting for you', { timeout: 15_000 });
  await expect(l.getByTestId('device-link-source')).toContainText("127.0.0.1");
  await expect(l.getByTestId('device-link-source')).toContainText("this computer's address");
  await expect(l.getByTestId('device-link-warning')).toHaveCount(0);
  // The long link string scrolls in its own box: the panel is no wider than the drawer.
  expect(await panel.evaluate((e) => e.parentElement!.scrollWidth - e.parentElement!.clientWidth)).toBe(0);
  // Claimed values are in boxes of their own, with the mark outside them.
  const claims = l.getByTestId('device-link-claims');
  await expect(claims.locator('dt')).toHaveText('claimed by the app');
  await expect(claims.locator('dd')).toHaveText(['STUDY-PC', 'windows 11', 'sam', '0.1.0']);

  // The page never shows the fingerprint of a link that waits; the button needs 8 characters, the node the right ones.
  const print = fingerprint(id);
  expect(await page.content()).not.toContain(print);
  const confirm = pending.getByRole('button', { name: 'Confirm the link' });
  const box = pending.getByLabel('Fingerprint');
  await expect(confirm).toBeDisabled();
  await box.fill('AAAA-AAA');
  await expect(confirm).toBeDisabled();
  await box.fill(print.startsWith('AAAA') ? 'BBBB-BBBB' : 'AAAA-AAAA');
  await confirm.click();
  await expect(panel.getByRole('alert')).toBeVisible();
  await expect(l).toContainText('waits for you');
  await box.fill(print.replace('-', '').toLowerCase());
  await confirm.click();
  await expect(l.locator('.badge').first()).toHaveText('active');
  await expect(l).toContainText(print);

  // Shown once: the panel opened again has no link string.
  await open('Study PC');
  await expect(row("Sam's account")).toHaveCount(1);
  await expect(page.getByTestId('device-link-string')).toHaveCount(0);
  expect(await page.content()).not.toContain(line);
});

test('api_909 remove and revoke a link', async () => {
  const panel = await open('Study PC');
  const l = row("Sam's account");
  await l.getByRole('button', { name: /^Remove the link/ }).click();
  await expect(l.getByTestId('device-link-ask')).toContainText('after 14 days');
  await l.getByRole('button', { name: 'Start the removal' }).click();
  await expect(l).toContainText('being removed');
  await l.getByRole('button', { name: /^Complete the removal of the link/ }).click();
  await l.getByRole('button', { name: 'End the link now' }).click();
  await expect(l.locator('.badge').first()).toHaveText('removed');

  // The two questions about the computer are not asked again.
  const line = await make('Work profile', {});
  const token = await redeem(line, install());
  const w = row('Work profile');
  await expect(w).toContainText('waits for you', { timeout: 15_000 });
  await w.getByRole('button', { name: /^Revoke the link/ }).click();
  const ask = w.getByTestId('device-link-ask');
  await expect(ask).toContainText('For a lost or stolen computer');
  await expect(ask).toContainText('within 30 seconds');
  await expect(ask).toContainText('within 16 minutes');
  await ask.getByRole('button', { name: 'Cancel' }).click();
  await expect(w).toContainText('waits for you');
  await w.getByRole('button', { name: /^Revoke the link/ }).click();
  await ask.getByRole('button', { name: 'End the link now' }).click();
  await expect(w.locator('.badge').first()).toHaveText('revoked');
  expect((await unlink(token)).status).toBe(401);
  await expect(panel.getByRole('alert')).toHaveCount(0);
});

test('api_907 exposed link finding', async () => {
  await open('Study PC');
  const token = await redeem(await make('Kim', { child: true }), install());
  // The same call without the proxy: the token crossed the network in clear.
  expect((await unlink(token, false)).status).toBe(403);
  await open('Study PC');
  const finding = row('Kim').getByTestId('device-link-finding');
  await expect(finding).toContainText('crossed the network without encryption');
  await expect(finding).toContainText('trusted_proxies');
  await expect(finding).toContainText('a deliberate unlink from this profile');
});

test('api_908 names switch on an unmanaged link', async () => {
  const put = await api('PUT', '/clients/Office%20PC', { match: ['127.0.0.12'], fixed: ['127.0.0.12'] });
  expect(put.status, JSON.stringify(put.json)).toBe(200);
  const panel = await open('Office PC');
  const token = await redeem(await make('Lee', { shared: false }), install());
  const l = row('Lee');
  const box = l.getByLabel('Show blocked names on this profile');
  await expect(l).toContainText('waits for you', { timeout: 15_000 });
  // On a computer of one person there is nothing to hide.
  await expect(box).toHaveCount(0);
  await panel.getByRole('group', { name: 'Does more than one person use this computer?' }).getByRole('button', { name: 'Yes' }).click();
  await expect(box).not.toBeChecked();
  await expect(l).toContainText('sees every name that was blocked on it, whoever asked');
  await box.click();
  await expect(box).toBeChecked();
  await open('Office PC');
  await expect(box).toBeChecked();
  // The app reads nothing before the link is confirmed.
  const r = await fetch(`${NODE}/api/v1/self/blocked`, { headers: { authorization: `Bearer ${token}`, 'x-forwarded-proto': 'https' } });
  expect([r.status, (await r.json()).reason]).toEqual([403, 'pending']);
});

test('api_909 allow the user to stop the DNS part', async () => {
  await open('Study PC');
  const label = 'Child profile';
  const token = await redeem(await make(label, { child: true }), install());
  const l = row(label);
  await expect(l).toContainText("managed: a child's profile", { timeout: 15_000 });
  const box = l.getByLabel('The user may stop the DNS part');
  await expect(box).not.toBeChecked();
  await expect(l).toContainText("Off by default. It does not remove the link");
  await box.click();
  await expect(box).toBeChecked();
  await open('Study PC');
  await expect(row(label).getByLabel('The user may stop the DNS part')).toBeChecked();
  // It allows no more than that: the computer cannot end a managed link.
  const r = await unlink(token);
  expect([r.status, (await r.json()).code]).toEqual([403, 'managed_link']);
  // One managed profile makes the others on that computer managed, and the page says why.
  await make('Guest', {});
  await expect(row('Guest')).toContainText('managed: another profile here is managed');
});

test('api_909 offered matcher wording', async () => {
  // A new computer: its device is matched by a network only, so its address is not known as its own.
  await device('New laptop', '198.51.100.0/24');
  await api('DELETE', '/clients/Study%20PC');
  await open('New laptop');
  await redeem(await make('Alex', { shared: false }), install());
  const l = row('Alex');
  await expect(l.getByTestId('device-link-warning')).toContainText('expected for a new computer', { timeout: 15_000 });
  // Not managed: no switch for the DNS part.
  await expect(l.getByLabel('The user may stop the DNS part')).toHaveCount(0);
  await l.getByRole('button', { name: 'Match this computer to New laptop' }).click();
  const ask = l.getByTestId('device-link-ask');
  await expect(ask).toContainText("The computer at 127.0.0.1 will get New laptop's rules. Adopt only if that is the computer you meant.");
  await expect(ask).not.toContainText('makes up');
  await expect(ask).toContainText('marked as fixed to this computer');
  await ask.getByRole('button', { name: 'Adopt the match' }).click();
  await expect(l.getByRole('button', { name: /^Match this computer/ })).toHaveCount(0);
  const d = await api('GET', '/clients/New%20laptop');
  expect(d.json.match).toEqual(['198.51.100.0/24', '127.0.0.1']);
  expect(d.json.fixed).toEqual(['127.0.0.1']);

  // A MAC that the computer makes up: the node of this test sees none, so its answer is changed on the way.
  await page.route('**/api/v1/clients/*/links', async (r) => {
    if (r.request().method() !== 'GET') return r.fallback();
    const answer = await r.fetch();
    const body = await answer.json();
    for (const x of body.links) if (x.state === 'pending') x.offeredMatcher = { matcher: '02:00:5e:00:53:01', randomised: true };
    await r.fulfill({ response: answer, json: body });
  });
  await open('New laptop');
  await l.getByRole('button', { name: 'Match this computer to New laptop' }).click();
  await expect(ask).toContainText('02:00:5e:00:53:01');
  await expect(ask).toContainText('one the computer makes up and may change');
  await page.unroute('**/api/v1/clients/*/links');
});

test('clu_901 a lost revoke is applied first and dropped only after a question', async () => {
  // One node has no failover: its list is changed on the way, and what the page sends is read instead of sent.
  const sent: unknown[] = [];
  await page.route('**/api/v1/clients/*/links', async (r) => {
    if (r.request().method() !== 'GET') return r.fallback();
    const answer = await r.fetch();
    const body = await answer.json();
    body.conflicts = [{ linkId: 'ln_lost', label: 'Old profile', kind: 'ended', version: '9f86d081884c7d65' }];
    const l = body.links.find((x: { state: string }) => x.state !== 'ended');
    l.findings = ['two_installs'];
    await r.fulfill({ response: answer, json: body });
  });
  await page.route('**/links/ln_lost/conflict', async (r) => {
    sent.push(r.request().postDataJSON());
    await r.fulfill({ status: 204 });
  });
  await open('New laptop');
  const c = page.getByTestId('device-link-conflict');
  await expect(c).toContainText('An earlier primary ended the link “Old profile”');
  await c.getByRole('button', { name: 'Keep the link…' }).click();
  await expect(c).toContainText('goes on working, although an administrator ended it');
  expect(sent).toEqual([]);
  await c.getByRole('button', { name: 'Cancel' }).click();
  await c.getByRole('button', { name: 'End it now' }).click();
  await expect.poll(() => sent).toEqual([{ kind: 'ended', version: '9f86d081884c7d65', apply: true }]);

  // Two installs: what it can mean, and both answers beside it.
  const finding = page.getByTestId('device-link-finding').filter({ hasText: 'may have been copied' });
  await expect(finding.getByRole('button', { name: 'I know why: clear this' })).toBeVisible();
  await finding.getByRole('button', { name: 'Revoke' }).click();
  await expect(page.getByTestId('device-link-ask')).toContainText('lost or stolen');
  await page.unrouteAll();
});

const self = async (token: string) => {
  const r = await fetch(`${NODE}/api/v1/self`, { headers: { authorization: `Bearer ${token}`, 'x-forwarded-proto': 'https' } });
  expect(r.status).toBe(200);
  return r.json();
};

test('api_908 device page texts and forwarder line', async () => {
  await device('Desk PC', '127.0.0.9');
  await open('Desk PC');
  const id = install();
  const token = await redeem(await make('Robin', { shared: false }), id);
  const l = row('Robin');
  await expect(l).toContainText('waits for you', { timeout: 15_000 });
  await l.getByLabel('Fingerprint').fill(fingerprint(id));
  await l.getByRole('button', { name: 'Confirm the link' }).click();
  await expect(l.locator('.badge').first()).toHaveText('active');

  const about = page.getByTestId('device-link-self');
  await expect(about).toContainText("the device's name (Desk PC), the name of the profile, and the group's name");
  await expect(about).toContainText('a router that forwards to WrenDNS');
  await expect(about).toContainText('IPv6');
  // An address without the mark is not one computer's: the app is told so, and the page says why.
  await expect(about).toContainText("cannot tell this computer's queries from others'");
  expect((await self(token)).usage.reason).toBe('shared_attribution');
  const mark = about.getByLabel('127.0.0.9 is fixed to this computer');
  await expect(mark).not.toBeChecked();
  await mark.click();
  await expect(about.getByLabel('127.0.0.9 is fixed to this computer')).toBeChecked();
  await expect(about).not.toContainText('cannot tell');
  expect((await self(token)).usage.available).toBe(true);
});

test('api_908 resolvers and group display name settings', async () => {
  const token = await test.step('a linked computer', async () => {
    await device('Loft PC', '127.0.0.10', true);
    await open('Loft PC');
    const id = install();
    const t = await redeem(await make('Lee', { shared: false }), id);
    const l = row('Lee');
    await expect(l).toContainText('waits for you', { timeout: 15_000 });
    await l.getByLabel('Fingerprint').fill(fingerprint(id));
    await l.getByRole('button', { name: 'Confirm the link' }).click();
    await expect(l.locator('.badge').first()).toHaveText('active');
    return t;
  });
  await page.keyboard.press('Escape');
  const card = page.getByTestId('editor-clients');
  await card.getByRole('button', { name: 'Edit' }).click();
  await page.getByLabel(/^Addresses \(one per line\)/).fill('192.0.2.53\n2001:db8::53');
  await page.getByRole('button', { name: 'Check', exact: true }).click();
  await page.getByRole('button', { name: 'Apply', exact: true }).click();
  await expect(card).toContainText('192.0.2.53, 2001:db8::53');
  expect((await self(token)).resolvers).toEqual(['192.0.2.53', '2001:db8::53']);
  // The other setting of the section is as it was.
  const e = await api('GET', '/config/entries?kind=clients');
  expect(e.json.items[0].definition.mdns).toBe(false);

  // The group's name on linked computers: only what was set for them.
  expect((await self(token)).group).toBeNull();
  const made = await api('PUT', '/groups/default', { name: 'default' });
  expect(made.status, JSON.stringify(made.json)).toBe(200);
  await page.goto(`${NODE}/#/groups`);
  const groups = page.getByTestId('editor-group');
  await groups.getByTestId('entry-row').filter({ hasText: 'default' }).getByRole('button', { name: 'Edit' }).click();
  await page.getByLabel(/^Name on linked computers/).fill('Family');
  await page.getByRole('button', { name: 'Check', exact: true }).click();
  await page.getByRole('button', { name: 'Apply', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Apply', exact: true })).toHaveCount(0);
  expect((await self(token)).group).toBe('Family');
  const bad = await api('PUT', '/groups/default', { name: 'default', display_name: 'a\u202eb' });
  expect(bad.status).toBe(422);
});

test('dsc_922 claimed report on the device page', async () => {
  await device('Den PC', '127.0.0.11', true);
  await device('Printer', '02:00:5e:00:53:02');
  await open('Den PC');
  const id = install();
  const token = await redeem(await make('Jo', { shared: false }), id);
  const l = row('Jo');
  await expect(l).toContainText('waits for you', { timeout: 15_000 });
  await expect(l.getByTestId('device-report')).toHaveCount(0);
  const r = await fetch(`${NODE}/api/v1/self/report`, {
    method: 'PUT',
    headers: { authorization: `Bearer ${token}`, 'wren-install-id': id, 'content-type': 'application/json', 'x-forwarded-proto': 'https' },
    body: JSON.stringify({
      schema: 1,
      reportedAt: new Date().toISOString(),
      truncated: true,
      appVersion: '0.1.0',
      os: { family: 'windows', version: '11' },
      hostName: { value: '<b>DEN-PC</b>' },
      serial: { value: 'SN-12345' },
      adapters: [{ name: 'Ethernet', kind: 'ethernet', mac: { value: '02005e005302' }, up: { value: true }, addresses: [{ address: '192.0.2.70', prefixLength: 24 }] }],
      resolvers: [{ address: '198.51.100.53', adapter: 0, source: 'static' }],
      encryptedDns: { os: { state: 'on', server: 'https://user:key@dns.example/dns-query?x=1' }, browsers: [{ browser: 'firefox', state: 'off', byPolicy: true }] },
    }),
  });
  expect(r.status).toBe(204);

  // The open page shows it by itself, with what it shares with another device.
  const box = l.getByTestId('device-report');
  await expect(box).toContainText('The app reported about its computer', { timeout: 15_000 });
  const finding = l.getByTestId('device-link-finding').filter({ hasText: 'belongs to another device' });
  await expect(finding).toContainText('The MAC address is also that of Printer.');
  await expect(finding).toContainText('WrenDNS changed nothing');
  await expect(box.locator('dl')).toHaveCount(0);
  await box.getByRole('button', { name: 'Show the report' }).click();
  await expect(box).toContainText('Claimed by the Wren app on Jo');
  await expect(box).toContainText("The app sent part of this computer's adapters.");
  await expect(box.locator('dd')).toHaveText([
    'windows 11', '0.1.0', '<b>DEN-PC</b>', 'SN-12345',
    'Ethernet, ethernet, up', '02:00:5e:00:53:02', '192.0.2.70/24',
    '198.51.100.53', 'static on adapter 1', 'on, dns.example', 'off', 'by policy',
  ]);
  for (const t of await box.locator('dt').allInnerTexts()) expect(t).toContain('claimed');
  await expect(box).not.toContainText('user:key');
  const panel = page.getByTestId('device-links');
  expect(await panel.evaluate((e) => e.parentElement!.scrollWidth - e.parentElement!.clientWidth)).toBe(0);
  await box.getByRole('button', { name: 'Help: What the app reports' }).click();
  await expect(page.getByText('All of it is a claim.')).toBeVisible();

  // The device is matched as before.
  const d = await api('GET', '/clients/Den%20PC');
  expect(d.json.match).toEqual(['127.0.0.11']);
});
