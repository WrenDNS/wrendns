// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-919 (ADR-1242, T31.36) — Settings → Companions: how companions find WrenDNS, the box "Can be found on
// the network", and the offer in the certificate form. The two settings are saved on the real server. This
// suite's node has no HTTPS of its own, so what the page shows while it is on comes from a stand-in (the
// node's side is tested in crates/wrendns/src/name_grants/beacon_tests.rs).
import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { signInSent } from './signin';

test.describe.configure({ mode: 'serial' });

type Json = Record<string, any>;
const SETTINGS = '/api/v1/local-settings/default';
const ON: Json = {
  state: 'on',
  names: ['companion.home.example.net', '_wrendns._tcp.home.example.net', '_services._dns-sd._udp.home.example.net'],
  targets: ['dns.home.example.net:443'],
  addresses: ['192.0.2.53'],
  services: ['films-app'],
};
let ctx: BrowserContext;
let page: Page;
let headers: Record<string, string>;
const box = () => page.getByTestId('discovery');
const stored = async () => ((await (await page.request.get('/api/v1/config/entries?kind=local')).json()).items[0] as Json).definition as Json;

/** The page with `discovery` and `grants` as a node would answer them; what was sent to it. */
async function stand(discovery: Json, grants: Json[] = []): Promise<Json[]> {
  const sent: Json[] = [];
  await page.route(/\/api\/v1\/name-grants(\/|$|\?)/, (r) => {
    if (r.request().method() === 'PATCH') {
      const body = JSON.parse(r.request().postData()!) as Json;
      sent.push(body);
      Object.assign(grants[0], body);
      return r.fulfill({ json: grants[0] });
    }
    return r.fulfill({ json: { zone: 'home.example.net', grants, max: 16, passwordNeeded: false, discovery, window: { open: false, secondsLeft: 0, requests: 0, ready: 0, maxRequests: 8, full: false, wrongCodes: 0 } } });
  });
  await page.goto('/#/settings?tab=account');
  await page.goto('/#/settings?tab=companions');
  await expect(box()).toBeVisible();
  return sent;
}

test.beforeAll(async ({ browser }) => {
  ctx = await browser.newContext();
  page = await ctx.newPage();
  await page.goto('/');
  await signInSent(page, 'admin', 'correct horse battery');
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });
  headers = { 'x-csrf-token': (await (await page.request.get('/api/v1/auth/status')).json()).csrfToken as string };
});
test.afterEach(() => page.unrouteAll({ behavior: 'wait' }));
test.afterAll(async () => {
  await page?.request.delete(SETTINGS, { headers });
  await ctx?.close();
});

test('api_919 the real server: the state in words, and both settings', async () => {
  expect((await page.request.put(SETTINGS, { headers, data: { device_domain: 'home.example.net', device_ttl: 90 } })).status()).toBe(200);
  await page.goto('/#/settings?tab=companions');
  await expect(box().getByTestId('discovery-state')).toHaveText('Not answered');
  // The node looks at its settings every 10 seconds.
  await expect(async () => {
    await page.reload();
    await expect(box()).toContainText('This node has no HTTPS of its own', { timeout: 2_000 });
  }).toPass({ timeout: 40_000 });
  await box().getByTestId('discovery-shared').fill('DNS.home.example.net');
  await box().getByTestId('discovery-save').click();
  await expect(box().getByTestId('discovery-saved')).toBeVisible();
  await box().getByTestId('discovery-on').click();
  await expect(box().getByTestId('discovery-on')).not.toBeChecked();
  // The other fields of the entry stay.
  expect(await stored()).toMatchObject({ device_domain: 'home.example.net', device_ttl: 90, shared_name: 'dns.home.example.net', companion_discovery: false });

  // An address is no name.
  await box().getByTestId('discovery-shared').fill('192.0.2.53');
  await box().getByTestId('discovery-save').click();
  await expect(box().getByRole('alert')).toContainText('not an address');

  // And the card for device names leaves these two as they are.
  await page.goto('/#/local-dns');
  await page.getByTestId('device-names-edit').click();
  const form = page.getByTestId('device-names-form');
  await form.getByLabel('TTL of device names (seconds)').fill('75');
  await form.getByRole('button', { name: 'Check' }).click();
  await form.getByRole('button', { name: 'Apply' }).click();
  await expect(form).toHaveCount(0);
  expect(await stored()).toMatchObject({ device_ttl: 75, shared_name: 'dns.home.example.net', companion_discovery: false });
});

test('api_919 where companions are sent, an own record, and a shared name without one', async () => {
  await stand({ ...ON, ownRecords: ['companion.home.example.net'], sharedNameUnknown: true, overWildcard: true });
  await expect(box().getByTestId('discovery-state')).toHaveText('On');
  await expect(box().getByTestId('discovery-facts')).toContainText('companion.home.example.net (192.0.2.53)');
  await expect(box().getByTestId('discovery-facts')).toContainText('dns.home.example.net:443');
  await expect(box().getByTestId('discovery-facts')).toContainText('films-app');
  await expect(box().getByTestId('discovery-own')).toContainText('Your own record is answered');
  await expect(box().getByTestId('discovery-wildcard')).toContainText('A wildcard record of yours');
  await expect(box().getByTestId('discovery-unknown')).toContainText('has no record');
});

test('api_919 an approved companion can be listed, and taken off the list', async () => {
  const grant: Json = { id: 'films-app', displayName: 'Films', label: 'films', names: ['films.home.example.net', '_films-app._tcp.home.example.net', '_films-app._udp.home.example.net'], state: 'active', key: '0123456789abcdef', approved: new Date().toISOString(), approvedBy: 'admin', quiet: false, askFirst: false, onHold: false, newKeyWanted: false, companion: false, findable: false };
  const sent = await stand(ON, [grant]);
  const row = page.getByTestId('names-row-films-app');
  await row.getByTestId('names-may').click();
  const findable = row.getByTestId('names-findable');
  await expect(findable).not.toBeChecked();
  await findable.click();
  await expect(findable).toBeChecked();
  await findable.click();
  await expect(findable).not.toBeChecked();
  expect(sent).toEqual([{ findable: true }, { findable: false }]);
  // Without service names there is nothing to find.
  await page.unrouteAll({ behavior: 'wait' });
  await stand(ON, [{ ...grant, names: ['films.home.example.net'] }]);
  await row.getByTestId('names-may').click();
  await expect(row.getByTestId('names-ask-first')).toBeVisible();
  await expect(findable).toHaveCount(0);
});

test('api_919 the certificate form offers the name that its names leave out', async () => {
  await stand(ON);
  await page.goto('/#/locations');
  await page.getByTestId('cert-add').click();
  const form = page.getByTestId('cert-form');
  await form.getByRole('combobox').first().selectOption('cluster');
  const names = form.getByRole('textbox');
  const offer = form.getByTestId('cert-companion');
  await names.fill('dns.home.example.net');
  await expect(offer).toContainText('companion.home.example.net');
  await form.getByTestId('cert-companion-add').click();
  await expect(names).toHaveValue('dns.home.example.net\ncompanion.home.example.net');
  await expect(offer).toHaveCount(0);
  await names.fill('*.home.example.net');
  await expect(offer).toHaveCount(0);
});
