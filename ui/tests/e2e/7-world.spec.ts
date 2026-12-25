// REQ: OBS-902, NFR-001 (T26.4, T26.5, ADR-958, ADR-959, ADR-970) - the GeoIP database's card in
// Settings and the world view. The GeoIP card runs against the real node and a fake HTTPS source
// the harness trusts (`WRENDNS_GEOIP_TEST`, a debug build only); the world view's drawing is
// tested with data mocked by `page.route`, and one test asks the node's own route after real
// lookups (T26.7, ADR-1122: the node records the answer address). The pure parts are tested
// without a browser. These tests sign in as the admin
// `1-ui.spec.ts` created, so run the whole suite, not this file alone.
import { expect, test, type Browser, type BrowserContext, type Page } from '@playwright/test';
import { createServer, type Server } from 'node:https';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { gzipSync } from 'node:zlib';
import { BASE_URL, PORTS } from './ports';
import { query } from './dns';
import { city, mmdb, owner } from './mmdb';
import { HOME_COUNTRY_LINK } from '../../src/lib/home-link';
import { placeShort, placeTitle, whyNotPlaced, whyRowNotPlaced } from '../../src/lib/locate';
import { arcPath, cityDots, cityRows, countryName, countryPoint, groupUpstreams, landPath, place, placeMarkers, project, upstreamsOnly, whyUnavailable, MAP_H, MAP_W, type World } from '../../src/lib/world';
import { COUNTRY_DATA, GRID, LAND_MASK } from '../../src/lib/world-data';

test.describe.configure({ mode: 'serial' });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const OPERATOR = { user: 'geo-operator', pass: 'geo operator long password' };
const VIEWER = { user: 'worldviewer', pass: 'a viewer pass phrase 7' };
const MAXMIND_ACCOUNT = '987654';
const MAXMIND_KEY = 'maxmind-e2e-license-key';
// One build time for all requests: the checksum and the archive are asked for one after the other, and a
// database that is built anew for each would differ when the second changes between them.
const MAXMIND_BUILT = Math.floor(Date.now() / 1000);
const MAXMIND_AUTH = `Basic ${Buffer.from(`${MAXMIND_ACCOUNT}:${MAXMIND_KEY}`).toString('base64')}`;

/** Minimal ustar `.tar.gz` builder holding a single `.mmdb` member. */
function makeTarGz(entryName: string, body: Buffer): Buffer {
  const header = Buffer.alloc(512, 0);
  header.write(entryName, 0, Math.min(entryName.length, 100), 'utf8');
  header.write('0000644\0', 100, 8, 'ascii');
  header.write('0000000\0', 108, 8, 'ascii');
  header.write('0000000\0', 116, 8, 'ascii');
  header.write(`${body.length.toString(8).padStart(11, '0')}\0`, 124, 12, 'ascii');
  header.write('00000000000\0', 136, 12, 'ascii');
  header.write('        ', 148, 8, 'ascii');
  header[156] = 0x30; // '0' regular file
  header.write('ustar\0', 257, 6, 'ascii');
  header.write('00', 263, 2, 'ascii');
  let sum = 0;
  for (const b of header) sum += b;
  header.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');
  const rem = body.length % 512;
  const pad = rem === 0 ? Buffer.alloc(0) : Buffer.alloc(512 - rem, 0);
  return gzipSync(Buffer.concat([header, body, pad, Buffer.alloc(1024, 0)]));
}

// ---- The fake source: a gzip CSV with both families and four countries (the harness accepts a small one).
// 192.0.2.0/24 is where the e2e node's stub upstream (`server.mjs`) points every answer.
const CSV = [
  '1.0.0.0,1.0.0.255,AU',
  '8.8.8.0,8.8.8.255,US',
  '192.0.2.0,192.0.2.255,IE',
  '185.60.216.0,185.60.216.255,IE',
  '2001:db8::,2001:db8::ffff,NL',
  '2606:4700::,2606:4700::ffff,US',
].join('\n');
let source: Server;
let hits = 0;
// REQ: OBS-902 (T26.10) - the city and network owner files: requests for them, and what the source serves.
let editionHits = 0;
let cityBody: 'good' | 'damaged' = 'good';
const fixtures = resolve(import.meta.dirname, 'fixtures');

test.beforeAll(async () => {
  source = createServer(
    { key: readFileSync(join(fixtures, 'geoip-source-key.pem')), cert: readFileSync(join(fixtures, 'geoip-source-cert.pem')) },
    (req, res) => {
      hits++;
      const parsed = new URL(req.url ?? '/', 'https://127.0.0.1');
      const mmMatch = /^\/maxmind\/([^/]+)\/download$/.exec(parsed.pathname);
      if (mmMatch) {
        if (req.headers.authorization !== MAXMIND_AUTH) {
          res.writeHead(401, { 'content-length': '0' });
          res.end();
          return;
        }
        const edId = mmMatch[1];
        const suffix = parsed.searchParams.get('suffix');
        const dbBytes = edId.includes('ASN')
          ? mmdb(edId, [
              { cidr: '8.8.8.0/24', record: owner(15169, 'Example Org') },
              { cidr: '192.0.2.0/24', record: owner(64500, 'Example Hosting') },
            ], MAXMIND_BUILT)
          : edId.includes('City')
            ? mmdb(edId, [
                { cidr: '8.8.8.0/24', record: city('US', 'Mountain View', 37.4, -122.1) },
                { cidr: '192.0.2.0/24', record: city('IE', 'Dublin', 53.3, -6.3) },
              ], MAXMIND_BUILT)
            : mmdb(edId, [
                { cidr: '8.8.8.0/24', record: { country: { iso_code: 'US' } } },
                { cidr: '192.0.2.0/24', record: { country: { iso_code: 'IE' } } },
              ], MAXMIND_BUILT);
        const archive = makeTarGz(`${edId}_20261222/${edId}.mmdb`, dbBytes);
        if (suffix === 'tar.gz') {
          res.writeHead(200, { 'content-type': 'application/gzip', 'content-length': String(archive.length) });
          res.end(archive);
        } else if (suffix === 'tar.gz.sha256') {
          const hex = createHash('sha256').update(archive).digest('hex');
          const line = Buffer.from(`${hex}  ${edId}.tar.gz\n`);
          res.writeHead(200, { 'content-type': 'text/plain', 'content-length': String(line.length) });
          res.end(line);
        } else {
          res.writeHead(404);
          res.end();
        }
        return;
      }
      if (req.url === '/dbip.csv.gz') {
        // A real source announces its length: Check and the space gate go by it.
        const body = gzipSync(Buffer.from(CSV + '\n'));
        res.writeHead(200, { 'content-type': 'application/gzip', 'content-length': String(body.length) });
        res.end(body);
      } else if (/^\/dbip-(city|asn)-lite-\d{4}-\d{2}\.mmdb\.gz$/.test(req.url ?? '')) {
        // A database the test wrote (never a real one): IPv4, 24-bit records, two networks. The e2e node's
        // stub upstream answers 192.0.2.7 to every query.
        editionHits++;
        const isCity = req.url?.includes('-city-');
        const file = isCity
          ? cityBody === 'good'
            ? mmdb('Test-City-Lite', [
                { cidr: '8.8.8.0/24', record: city('US', 'Mountain View', 37.4, -122.1) },
                { cidr: '192.0.2.0/24', record: city('IE', 'Dublin', 53.3, -6.3) },
              ])
            : Buffer.from('this is not a MaxMind database '.repeat(40))
          : mmdb('Test-ASN-Lite', [
              { cidr: '8.8.8.0/24', record: owner(15169, 'Example Org') },
              { cidr: '192.0.2.0/24', record: owner(64500, 'Example Hosting') },
            ]);
        const body = gzipSync(file);
        res.writeHead(200, { 'content-type': 'application/gzip', 'content-length': String(body.length) });
        res.end(body);
      } else if (req.url === '/big.csv.gz') {
        // REQ: OBS-902 (T26.9) - a file of 20 MiB: over the 16 MiB smallest `max_size`, so Check refuses it
        // from the response's length alone (the node closes the request without reading the body).
        res.writeHead(200, { 'content-type': 'application/gzip', 'content-length': String(20 * 1024 * 1024) });
        res.end(Buffer.alloc(20 * 1024 * 1024, 1));
      } else {
        res.writeHead(404);
        res.end();
      }
    },
  );
  await new Promise<void>((ok) => source.listen(PORTS.geoipSource, '127.0.0.1', ok));
});
test.afterAll(async () => {
  await new Promise<void>((ok) => source.close(() => ok()));
});
const SOURCE_URL = `https://127.0.0.1:${PORTS.geoipSource}/dbip.csv.gz`;
const BIG_URL = `https://127.0.0.1:${PORTS.geoipSource}/big.csv.gz`;
// Every control of the GeoIP card an admin has and nobody else does (T26.9 added the check and the limits; T26.11 added providers, secret key and upload).
const GEOIP_CONTROLS = ['geoip-toggle', 'geoip-provider', 'geoip-url', 'geoip-sha', 'geoip-home', 'geoip-save', 'geoip-update', 'geoip-delete', 'geoip-check-btn', 'geoip-upload-btn', 'geoip-city-upload-btn', 'geoip-owner-upload-btn', 'geoip-account-id', 'geoip-license-key', 'geoip-limits', 'geoip-max-size', 'geoip-min-free', 'geoip-keep-previous', 'geoip-dir', 'geoip-write-rate', 'geoip-databases', 'geoip-db-country', 'geoip-db-city', 'geoip-db-network-owner'];

let adminState: Awaited<ReturnType<BrowserContext['storageState']>>;
test.beforeAll(async ({ browser }) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await page.goto('/');
  await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });
  adminState = await ctx.storageState();
  // The operator of the read-only test.
  const csrf = (await (await ctx.request.get('/api/v1/auth/status')).json()).csrfToken as string;
  const made = await ctx.request.post('/api/v1/users', { headers: { 'x-csrf-token': csrf }, data: { username: OPERATOR.user, password: OPERATOR.pass, role: 'operator' } });
  expect([200, 201, 409]).toContain(made.status());
  const madeViewer = await ctx.request.post('/api/v1/users', { headers: { 'x-csrf-token': csrf }, data: { username: VIEWER.user, password: VIEWER.pass, role: 'viewer' } });
  expect([200, 201, 409]).toContain(madeViewer.status());
  await ctx.close();
});

interface Opened {
  page: Page;
  ctx: BrowserContext;
  problems: string[];
  external: string[];
  world: { body: unknown; status: number; requests: string[] };
}

const problemFilter = (text: string) => /status of (40[134]|409|422|429) \(/.test(text);

/** A page with the world view's data mocked (`o.world.body`); `reducedMotion` and the storage state are the caller's. */
async function open(browser: Browser, body: unknown, opts: { reducedMotion?: 'reduce'; state?: typeof adminState; mock?: boolean } = {}): Promise<Opened> {
  const ctx = await browser.newContext({ storageState: opts.state ?? adminState, reducedMotion: opts.reducedMotion });
  const page = await ctx.newPage();
  const o: Opened = { page, ctx, problems: [], external: [], world: { body, status: 200, requests: [] } };
  page.on('pageerror', (e) => o.problems.push(`page error: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error' && !problemFilter(m.text())) o.problems.push(`console: ${m.text()}`);
  });
  const base = new URL(BASE_URL).origin;
  page.on('request', (r) => {
    if (!r.url().startsWith(base) && !r.url().startsWith('data:') && !r.url().startsWith('blob:')) o.external.push(r.url());
  });
  if (opts.mock !== false) {
    await page.route(/\/api\/v1\/map\/world(\?.*)?$/, async (route) => {
      o.world.requests.push(new URL(route.request().url()).search);
      if (o.world.status !== 200) {
        await route.fulfill({ status: o.world.status, contentType: 'application/problem+json', body: JSON.stringify({ type: 'about:blank', title: 'The map is off', status: o.world.status, code: 'map_disabled' }) });
        return;
      }
      await route.fulfill({ json: o.world.body });
    });
  }
  return o;
}
const goWorld = async (o: Opened, hash = '#/world') => {
  await o.page.goto(`/${hash}`);
  // The same address again is only a hash change: reload, so the page asks for what is mocked now.
  if (o.page.url().endsWith(hash)) await o.page.reload();
  await expect(o.page.getByRole('heading', { name: 'World view' })).toBeVisible();
};

const world = (over: Partial<World> = {}): World => ({
  available: true,
  updatedAt: '2026-11-18T12:00:00.000Z',
  windowSecs: 60,
  regions: [
    { cc: 'US', name: 'US', qps: 8, count: 480, slowPct: 4, health: 'green' },
    { cc: 'DE', name: 'DE', qps: 2, count: 120, slowPct: 22, health: 'yellow' },
    { cc: 'IE', name: 'IE', qps: 0.5, count: 30, slowPct: 0, health: 'idle' },
    { cc: 'NL', name: 'NL', qps: 1, count: 60, slowPct: 0, health: 'green' },
  ],
  markers: [
    { name: 'cloudflare', cc: 'US', qps: 4, health: 'green' },
    { name: 'quad9', cc: 'CH', qps: 1, health: 'red' },
  ],
  unplacedUpstreams: 1,
  unlocated: { count: 310 },
  ...over,
});

const running = (page: Page) => page.evaluate(() => document.getAnimations().filter((a) => (a.effect as KeyframeEffect | null)?.target?.classList?.contains('pulse') && a.playState === 'running').length);
const pausedCount = (page: Page) => page.evaluate(() => document.getAnimations().filter((a) => (a.effect as KeyframeEffect | null)?.target?.classList?.contains('pulse') && a.playState === 'paused').length);

// ================================================================== the world view

test('obs_902 world view draws arcs from a mocked answer', async ({ browser }) => {
  const o = await open(browser, world());
  await goWorld(o);
  const figure = o.page.getByTestId('world-figure');
  await expect(figure).toBeVisible();
  // An arc and an end for each country, once; the home marker says where they start.
  await expect(o.page.locator('[data-arc]')).toHaveCount(4);
  for (const cc of ['US', 'DE', 'IE', 'NL']) await expect(o.page.locator(`[data-country="${cc}"]`)).toHaveCount(1);
  // No home location is set: "Your network" is in the side list, not drawn on the map.
  await expect(o.page.getByTestId('world-home')).toHaveCount(0);
  await expect(o.page.getByTestId('world-home-item')).toContainText('Your network');
  // Colour is never alone: the shapes differ by state, and the label says it in words.
  const shapes = new Set<string>();
  for (const cc of ['US', 'DE', 'IE']) shapes.add((await o.page.locator(`[data-country="${cc}"] .shape`).getAttribute('d')) ?? '');
  expect(shapes.size).toBe(3);
  await expect(o.page.locator('[data-country="DE"]')).toHaveAttribute('aria-label', /Germany: Warning/);
  await expect(o.page.locator('[data-country="IE"]')).toHaveAttribute('aria-label', /Ireland: Idle/);
  // A group, not an image: its country marks stay reachable; the summary names the busiest.
  await expect(figure).toHaveAttribute('role', 'group');
  await expect(o.page.getByTestId('world-summary')).toContainText('United States 480');
  // The pulse's width follows the rate: the busiest arc is wider than the quietest.
  const w = async (cc: string) => Number(await o.page.locator(`[data-pulse="${cc}"]`).getAttribute('stroke-width'));
  expect(await w('US')).toBeGreaterThan(await w('IE'));
  // The "no location" counter and the upstream layer.
  await expect(o.page.getByTestId('world-unlocated')).toContainText('310 of 1,000 lookups have no location');
  await expect(o.page.locator('[data-marker]')).toHaveCount(2);
  await o.page.getByTestId('layer-upstreams').uncheck();
  await expect(o.page.locator('[data-marker]')).toHaveCount(0);
  await o.page.getByTestId('layer-upstreams').check();
  await expect(o.page.locator('[data-marker="CH"]')).toHaveAttribute('aria-label', /1 upstream in Switzerland, worst state Failing: quad9/);
  // The same filters narrow it: the node goes to the server, the state narrows what is drawn.
  await o.page.getByTestId('filter-health').selectOption('yellow');
  await expect(o.page.locator('[data-arc]')).toHaveCount(1);
  await expect(o.page.locator('[data-country="DE"]')).toHaveCount(1);
  await o.page.getByTestId('filter-clear').click();
  await expect(o.page.locator('[data-arc]')).toHaveCount(4);
  await o.page.goto('/#/world?node=home-dns');
  await expect.poll(() => o.world.requests.some((r) => r.includes('node=home-dns'))).toBe(true);
  // The attribution the licence asks for is on the page, and nothing was fetched from outside.
  await expect(o.page.getByTestId('world-attribution')).toContainText('IP geolocation by DB-IP.com');
  expect(o.external, 'no tile, font or script from outside').toEqual([]);
  expect(o.problems).toEqual([]);
  await o.ctx.close();
});

test('obs_902 world view says when geoip is off', async ({ browser }) => {
  const off = { available: false, reason: 'geoip_off', updatedAt: '2026-11-18T12:00:00.000Z', windowSecs: 60, regions: [], markers: [], unplacedUpstreams: 0, unlocated: { count: 300, reason: 'geoip_off' } };
  const o = await open(browser, off);
  await goWorld(o);
  const msg = o.page.getByTestId('world-unavailable');
  await expect(msg).toBeVisible();
  await expect(msg).toHaveAttribute('data-reason', 'geoip_off');
  await expect(msg).toContainText('GeoIP is off');
  await expect(o.page.locator('[data-arc]')).toHaveCount(0);
  // An admin gets the way to the setting; it opens the GeoIP card.
  await o.page.getByTestId('world-setting-link').click();
  await expect(o.page.getByTestId('geoip-card')).toBeVisible();
  // The database's missing state reads differently.
  o.world.body = { ...off, reason: 'geoip_missing' };
  await goWorld(o);
  await expect(o.page.getByTestId('world-unavailable')).toHaveAttribute('data-reason', 'geoip_missing');
  await expect(o.page.getByTestId('world-unavailable')).toContainText('not on this node yet');
  expect(o.problems).toEqual([]);
  await o.ctx.close();
});

test('obs_902 world view says when addresses are not recorded', async ({ browser }) => {
  const body = world({ available: false, reason: 'address_not_recorded', regions: [], unlocated: { count: 600, reason: 'address_not_recorded' } });
  const o = await open(browser, body);
  await goWorld(o);
  const msg = o.page.getByTestId('world-unavailable');
  await expect(msg).toHaveAttribute('data-reason', 'address_not_recorded');
  await expect(msg).toContainText("Answer addresses aren't recorded");
  // Nothing is claimed about answers; no link to a setting, because no setting changes it.
  await expect(o.page.locator('[data-arc]')).toHaveCount(0);
  await expect(o.page.getByTestId('world-setting-link')).toHaveCount(0);
  // The upstreams are still placed.
  await expect(o.page.locator('[data-marker]')).toHaveCount(2);
  expect(o.problems).toEqual([]);
  await o.ctx.close();
});

test('obs_902 world view labels upstream-only markers', async ({ browser }) => {
  const o = await open(browser, world({ available: false, reason: 'address_not_recorded', regions: [] }));
  await goWorld(o);
  await expect(o.page.getByTestId('world-upstream-only')).toHaveText('Upstream locations, not where answers point.');
  // The same words when the view is available but only markers came back.
  o.world.body = world({ regions: [], reason: undefined });
  await goWorld(o);
  await expect(o.page.getByTestId('world-upstream-only')).toBeVisible();
  await expect(o.page.getByTestId('world-summary')).toContainText('2 upstreams placed in 2 countries, 0 anycast, 0 not placed. No answers placed.');
  // With answers placed the label is gone.
  o.world.body = world();
  await goWorld(o);
  await expect(o.page.getByTestId('world-upstream-only')).toHaveCount(0);
  expect(o.problems).toEqual([]);
  await o.ctx.close();
});

test('obs_902 world view reduced motion and table', async ({ browser }) => {
  const o = await open(browser, world(), { reducedMotion: 'reduce' });
  await goWorld(o);
  // Nothing moves, there is no switch to turn motion on, and every arc says its rate in words.
  await expect(o.page.getByTestId('world-figure')).toHaveAttribute('data-motion', 'off');
  expect(await running(o.page)).toBe(0);
  await expect(o.page.getByTestId('pause-motion')).toHaveCount(0);
  await expect(o.page.getByTestId('rate-label')).toHaveCount(4);
  // The table is the same data as text.
  await o.page.getByTestId('view-table').click();
  const table = o.page.getByTestId('world-table');
  await expect(table).toBeVisible();
  await expect(table.locator('[data-region-row]')).toHaveCount(4);
  await expect(table.locator('[data-region-row="US"]')).toContainText('United States');
  await expect(table.locator('[data-region-row="DE"]')).toContainText('degraded');
  await expect(table.locator('[data-marker-row="quad9"]')).toContainText('Switzerland');
  await expect(o.page.getByTestId('world-figure')).toHaveCount(0);
  // The view is in the address, so it can be linked.
  expect(o.page.url()).toContain('view=table');
  expect(o.problems).toEqual([]);
  await o.ctx.close();
  // With motion on, the pulses run, "Pause motion" pauses them and a hidden tab pauses them too.
  const m = await open(browser, world());
  await m.page.addInitScript(() => {
    (window as unknown as { __vis: string }).__vis = 'visible';
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => (window as unknown as { __vis: string }).__vis });
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => (window as unknown as { __vis: string }).__vis === 'hidden' });
  });
  await goWorld(m);
  await expect.poll(() => running(m.page)).toBeGreaterThan(0);
  await m.page.getByTestId('pause-motion').click();
  await expect.poll(() => running(m.page)).toBe(0);
  expect(await pausedCount(m.page)).toBeGreaterThan(0);
  await m.page.getByTestId('pause-motion').click();
  await expect.poll(() => running(m.page)).toBeGreaterThan(0);
  await m.page.evaluate(() => {
    (window as unknown as { __vis: string }).__vis = 'hidden';
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await expect.poll(() => running(m.page)).toBe(0);
  await expect(m.page.getByTestId('world-state')).toContainText('hidden');
  await m.ctx.close();
});

test('obs_902 world view is a lazy chunk that is reachable from the menu and the map', async ({ browser }) => {
  const o = await open(browser, world());
  const chunks: string[] = [];
  o.page.on('request', (r) => {
    if (/assets\/World-.*\.js/.test(r.url())) chunks.push(r.url());
  });
  await o.page.goto('/#/map');
  await expect(o.page.getByRole('heading', { name: 'Network map' })).toBeVisible();
  expect(chunks, 'the world chunk is not loaded with the map').toEqual([]);
  await o.page.getByTestId('to-world-view').click();
  await expect(o.page.getByRole('heading', { name: 'World view' })).toBeVisible();
  expect(chunks.length).toBeGreaterThan(0);
  await o.page.getByTestId('to-network-map').click();
  await expect(o.page.getByRole('heading', { name: 'Network map' })).toBeVisible();
  // The menu has it, with the other Monitor pages.
  await o.page.goto('/#/');
  await expect(o.page.getByRole('link', { name: 'World view' })).toBeVisible();
  // The help topic opens.
  await o.page.goto('/#/world');
  await o.page.getByRole('button', { name: 'Help: Read the world view' }).click();
  await expect(o.page.getByTestId('help-panel')).toContainText('dot-grid world map');
  expect(o.problems).toEqual([]);
  await o.ctx.close();
});

test('obs_902 world view asks the real node and finds GeoIP off', async ({ browser }) => {
  // Unmocked: the node's own route. GeoIP is off by default, so that is what it says.
  const o = await open(browser, null, { mock: false });
  await goWorld(o);
  await expect(o.page.getByTestId('world-unavailable')).toHaveAttribute('data-reason', 'geoip_off');
  expect(o.problems).toEqual([]);
  await o.ctx.close();
});

// ================================================================== the GeoIP card (the real node)

async function card(browser: Browser, state = adminState): Promise<Opened> {
  const o = await open(browser, null, { mock: false, state });
  await o.page.goto('/#/settings?tab=queries');
  await expect(o.page.getByTestId('geoip-card')).toBeVisible();
  return o;
}

test('obs_902 geoip toggle and status', async ({ browser }) => {
  const o = await card(browser);
  // Off by default: nothing is fetched, the status says so, the controls are the admin's.
  await expect(o.page.getByTestId('geoip-state')).toContainText('Off');
  await expect(o.page.getByTestId('geoip-toggle')).not.toBeChecked();
  await expect(o.page.getByTestId('geoip-update')).toBeDisabled();
  await expect(o.page.getByTestId('geoip-attribution')).toContainText('DB-IP.com');
  expect(hits, 'nothing was requested while it was off').toBe(0);
  // Save is refused to a bad source before anything is fetched: the server names the field.
  await o.page.getByTestId('geoip-toggle').check();
  await o.page.getByTestId('geoip-url').fill('http://127.0.0.1/db.csv.gz');
  await o.page.getByTestId('geoip-save').click();
  await expect(o.page.getByRole('alert')).toContainText('map.geoip.source_url');
  expect(hits).toBe(0);
  for (let i = o.problems.length - 1; i >= 0; i--) if (/status of [45]\d\d \(/.test(o.problems[i])) o.problems.splice(i, 1);
  // The fake HTTPS source: saved, then fetched in the background; the status follows to Ready.
  await o.page.getByTestId('geoip-url').fill(SOURCE_URL);
  await o.page.getByTestId('geoip-home').fill('nl');
  await o.page.getByTestId('geoip-save').click();
  await expect(o.page.getByTestId('geoip-notice')).toContainText('starts fetching');
  await expect(o.page.getByTestId('geoip-state')).toContainText('Ready', { timeout: 30_000 });
  await expect(o.page.getByTestId('geoip-month')).toHaveText(/^\d{4}-\d{2}/);
  await expect(o.page.getByTestId('geoip-size')).toContainText('6 rows');
  await expect(o.page.getByTestId('geoip-updated')).toBeVisible();
  expect(hits, 'one download').toBe(1);
  // It persists: a fresh page shows the toggle on, the URL and the home country.
  await o.page.reload();
  await expect(o.page.getByTestId('geoip-toggle')).toBeChecked();
  await expect(o.page.getByTestId('geoip-url')).toHaveValue(SOURCE_URL);
  await expect(o.page.getByTestId('geoip-home')).toHaveValue('NL');
  // The status is also the API's, for everyone and for scripts.
  const status = await (await o.page.request.get('/api/v1/map/geoip')).json();
  expect(status).toMatchObject({ enabled: true, state: 'ready', rows: 6 });
  // The world view now has a database and the node records answer addresses (T26.7): it no
  // longer says "off" or "not recorded", whatever has been asked in the last minute.
  await o.page.goto('/#/world');
  await expect(o.page.getByRole('heading', { name: 'World view' })).toBeVisible();
  await expect(o.page.getByTestId('world-unavailable')).toHaveCount(0);
  expect(o.problems).toEqual([]);
  await o.ctx.close();
});

test('obs_902 admin updates now', async ({ browser }) => {
  const o = await card(browser);
  // Download is offered once Check has shown the size and the space (T26.9).
  await expect(o.page.getByTestId('geoip-update')).toBeDisabled();
  await o.page.getByTestId('geoip-check-btn').click();
  await expect(o.page.getByTestId('geoip-check-verdict')).toContainText('can go ahead');
  const before = hits;
  await expect(o.page.getByTestId('geoip-update')).toBeEnabled();
  await o.page.getByTestId('geoip-update').click();
  await expect(o.page.getByTestId('geoip-notice')).toContainText('Downloading now');
  // The node fetches (a second request to the source) and the status returns to Ready.
  await expect.poll(() => hits, { timeout: 30_000 }).toBe(before + 1);
  await expect(o.page.getByTestId('geoip-state')).toContainText('Ready', { timeout: 30_000 });
  expect(await (await o.page.request.get('/api/v1/map/geoip')).json()).toMatchObject({ state: 'ready' });
  expect(o.problems).toEqual([]);
  await o.ctx.close();
});

// REQ: OBS-902, NFR-001, API-901 (T26.9) - "Check" asks the source for the size and shows it with the space
// before anything is downloaded; a file over the limit is refused with both numbers, and Download waits for a
// check that says the install can go ahead.
test('obs_902 admin checks the size before download', async ({ browser }) => {
  const o = await card(browser);
  await expect(o.page.getByTestId('geoip-check')).toHaveCount(0);
  await expect(o.page.getByTestId('geoip-update')).toBeDisabled();
  const free = await o.page.getByTestId('geoip-free').textContent();
  expect(free).toMatch(/(KiB|MiB|GiB) on the volume|not checked/);
  // The check: the size, what the install needs, the space, the verdict. Nothing is downloaded.
  const before = hits;
  await o.page.getByTestId('geoip-check-btn').click();
  await expect(o.page.getByTestId('geoip-check-size')).toContainText('KiB');
  await expect(o.page.getByTestId('geoip-check-need')).toContainText('free');
  await expect(o.page.getByTestId('geoip-check-free')).toContainText('geoip');
  await expect(o.page.getByTestId('geoip-check-verdict')).toContainText('can go ahead');
  await expect(o.page.getByTestId('geoip-check')).toHaveAttribute('data-ok', 'true');
  await expect(o.page.getByTestId('geoip-update')).toBeEnabled();
  expect(hits - before, 'one request, the check, and no download').toBe(1);
  const status = await (await o.page.request.get('/api/v1/map/geoip')).json();
  expect(status.state).toBe('ready');
  // A file longer than the limit: the source says 20 MiB, the limit is its smallest, 16 MiB.
  await o.page.getByTestId('geoip-url').fill(BIG_URL);
  await o.page.getByTestId('geoip-max-size').fill('16MiB');
  await o.page.getByTestId('geoip-save').click();
  await expect(o.page.getByTestId('geoip-notice')).toContainText('Saved');
  await expect(o.page.getByTestId('geoip-check')).toHaveCount(0);
  await o.page.getByTestId('geoip-check-btn').click();
  const verdict = o.page.getByTestId('geoip-check-verdict');
  await expect(verdict).toContainText('too_large');
  await expect(verdict).toContainText('20.0 MiB');
  await expect(verdict).toContainText('16.0 MiB');
  await expect(o.page.getByTestId('geoip-check')).toHaveAttribute('data-ok', 'false');
  await expect(o.page.getByTestId('geoip-update')).toBeDisabled();
  // The scheduled path refuses it too: the status says so with the same numbers, and keeps the database.
  await expect(o.page.getByTestId('geoip-error')).toContainText('too_large', { timeout: 30_000 });
  await expect(o.page.getByTestId('geoip-error-detail')).toContainText('16.0 MiB');
  await expect(o.page.getByTestId('geoip-state')).toContainText('Ready');
  // Put the source back so the next tests find the small database.
  await o.page.getByTestId('geoip-url').fill(SOURCE_URL);
  await o.page.getByTestId('geoip-max-size').fill('2GiB');
  await o.page.getByTestId('geoip-save').click();
  await expect(o.page.getByTestId('geoip-notice')).toContainText('Saved');
  await expect(o.page.getByTestId('geoip-state')).toContainText('Ready', { timeout: 30_000 });
  await expect(o.page.getByTestId('geoip-size')).toContainText('6 rows', { timeout: 30_000 });
  for (let i = o.problems.length - 1; i >= 0; i--) if (/status of [45]\d\d \(/.test(o.problems[i])) o.problems.splice(i, 1);
  expect(o.problems).toEqual([]);
  await o.ctx.close();
});

// REQ: OBS-902, NFR-001 (T26.9) - the limits are an admin's: an admin edits them in the card and they persist
// with the rest of `[map.geoip]` (the source and the pin are kept when a limit is saved).
test('obs_902 admin sets geoip limits', async ({ browser }) => {
  const o = await card(browser);
  await expect(o.page.getByTestId('geoip-max-size')).toHaveValue('2GiB');
  await expect(o.page.getByTestId('geoip-write-rate')).toHaveValue('8MiB');
  await o.page.getByTestId('geoip-max-size').fill('1GiB');
  await o.page.getByTestId('geoip-min-free').fill('128MiB');
  await o.page.getByTestId('geoip-keep-previous').selectOption('never');
  await o.page.getByTestId('geoip-write-rate').fill('16MiB');
  await o.page.getByTestId('geoip-save').click();
  await expect(o.page.getByTestId('geoip-notice')).toContainText('Saved');
  const entry = await (await o.page.request.get('/api/v1/map-settings/default')).json();
  expect(entry.definition.geoip).toMatchObject({ max_size: '1GiB', min_free: '128MiB', keep_previous: 'never', write_rate: '16MiB', source_url: SOURCE_URL, home_country: 'NL' });
  // A value out of range is refused with the field's name; nothing was changed.
  await o.page.getByTestId('geoip-max-size').fill('8GiB');
  await o.page.getByTestId('geoip-save').click();
  await expect(o.page.getByRole('alert')).toContainText('map.geoip.max_size');
  // Back to the defaults.
  await o.page.reload();
  await o.page.getByTestId('geoip-max-size').fill('2GiB');
  await o.page.getByTestId('geoip-min-free').fill('');
  await o.page.getByTestId('geoip-keep-previous').selectOption('auto');
  await o.page.getByTestId('geoip-write-rate').fill('8MiB');
  await o.page.getByTestId('geoip-save').click();
  await expect(o.page.getByTestId('geoip-notice')).toContainText('Saved');
  const back = await (await o.page.request.get('/api/v1/map-settings/default')).json();
  expect(back.definition.geoip).toMatchObject({ max_size: '2GiB', keep_previous: 'auto', write_rate: '8MiB' });
  expect(back.definition.geoip.min_free ?? null).toBeNull();
  for (let i = o.problems.length - 1; i >= 0; i--) if (/status of [45]\d\d \(/.test(o.problems[i])) o.problems.splice(i, 1);
  expect(o.problems).toEqual([]);
  await o.ctx.close();
});

// REQ: OBS-902, NFR-001, NFR-003, API-901 (T26.10) - the three switches of the card: the city database is
// downloaded to disk and installed after its tree has been read in full, has its own status, size check and
// delete, and is switched off again.
test('obs_902 admin turns on the city database', async ({ browser }) => {
  // Two downloads, each waited for up to 30 s, and a 6 s wait at the end: more than the 30 s default
  // on a busy runner (CI 2026-12-01).
  test.setTimeout(120_000);
  const o = await card(browser);
  // The switches, with sizes and the licence line, before anything is downloaded.
  await expect(o.page.getByTestId('geoip-databases')).toBeVisible();
  await expect(o.page.getByTestId('geoip-db-country')).toBeChecked();
  await expect(o.page.getByTestId('geoip-db-city')).not.toBeChecked();
  await expect(o.page.getByTestId('geoip-db-network-owner')).not.toBeChecked();
  await expect(o.page.getByTestId('geoip-db-city')).toBeVisible();
  await expect(o.page.getByTestId('geoip-db-city-licence')).toContainText('DB-IP.com, CC BY 4.0');
  await expect(o.page.getByTestId('geoip-db-city').locator('xpath=ancestor::label')).toContainText('127 MB on disk');
  await expect(o.page.getByTestId('geoip-city')).toHaveCount(0);
  expect(editionHits, 'nothing was requested while it was off').toBe(0);
  // Switch it on and save: the node fetches the file in the background and the status follows to Ready.
  await o.page.getByTestId('geoip-db-city').check();
  await o.page.getByTestId('geoip-save').click();
  await expect(o.page.getByTestId('geoip-notice')).toContainText('Saved');
  await expect(o.page.getByTestId('geoip-city')).toBeVisible();
  await expect(o.page.getByTestId('geoip-city-state')).toContainText('Ready', { timeout: 30_000 });
  await expect(o.page.getByTestId('geoip-city-type')).toHaveText('Test-City-Lite');
  await expect(o.page.getByTestId('geoip-city-month')).toHaveText(/^\d{4}-\d{2}/);
  await expect(o.page.getByTestId('geoip-city-size')).toContainText('tree nodes of 24 bits');
  expect(editionHits, 'one download').toBe(1);
  // The status is the API's too, per edition; the country file is untouched.
  const status = await (await o.page.request.get('/api/v1/map/geoip')).json();
  const by = Object.fromEntries(status.editions.map((e: { edition: string }) => [e.edition, e]));
  expect(by.city).toMatchObject({ enabled: true, state: 'ready', databaseType: 'Test-City-Lite', recordSize: 24 });
  expect(by.country).toMatchObject({ enabled: true, state: 'ready' });
  expect(by.network_owner).toMatchObject({ enabled: false, state: 'off' });
  // Check shows the size and the space before a download; Download then takes it again.
  await expect(o.page.getByTestId('geoip-city-update')).toBeDisabled();
  await o.page.getByTestId('geoip-city-check-btn').click();
  await expect(o.page.getByTestId('geoip-city-check-verdict')).toContainText('can go ahead');
  await expect(o.page.getByTestId('geoip-city-check-size')).toContainText('KiB');
  await expect(o.page.getByTestId('geoip-city-check-need')).toContainText('free');
  const before = editionHits;
  await o.page.getByTestId('geoip-city-update').click();
  await expect(o.page.getByTestId('geoip-city-notice')).toContainText('Downloading now');
  await expect.poll(() => editionHits, { timeout: 30_000 }).toBeGreaterThan(before);
  await expect(o.page.getByTestId('geoip-city-state')).toContainText('Ready', { timeout: 30_000 });
  // Delete it: the file goes, and nothing is fetched until an admin presses Download.
  await o.page.getByTestId('geoip-city-delete').click();
  await o.page.getByTestId('geoip-city-delete-confirm').click();
  await expect(o.page.getByTestId('geoip-city-notice')).toContainText('Deleted');
  await expect(o.page.getByTestId('geoip-city-state')).toContainText('no database on this node yet');
  await expect(o.page.getByTestId('geoip-city-size')).toHaveCount(0);
  // Switched off again: the block goes and the status says off.
  await o.page.getByTestId('geoip-db-city').uncheck();
  await o.page.getByTestId('geoip-save').click();
  await expect(o.page.getByTestId('geoip-notice')).toContainText('Saved');
  await expect(o.page.getByTestId('geoip-city')).toHaveCount(0);
  const off = await (await o.page.request.get('/api/v1/map/geoip')).json();
  expect(off.editions.find((e: { edition: string }) => e.edition === 'city')).toMatchObject({ enabled: false, state: 'off' });
  // The node looks at its settings every 5 seconds: it must see the switch off (that ends the hold a delete puts
  // on fetching) before the next test switches it on again.
  await o.page.waitForTimeout(6_000);
  expect(o.problems).toEqual([]);
  await o.ctx.close();
});


// REQ: OBS-902, OBS-003, API-901 (T26.12, ADR-1122 sections 2 and 6) - the Query log's "Where answers point" against
// the real node: rows are placed when the page is read, with the city and network owner databases the card turned on
// (the test source puts 192.0.2.0/24 in Dublin, IE, owned by AS64500), and live rows are placed too.
test('obs_902 query log shows where answers point', async ({ browser }) => {
  test.setTimeout(120_000);
  // The city and network owner databases on, beside the country file.
  const c = await card(browser);
  await c.page.getByTestId('geoip-db-city').check();
  await c.page.getByTestId('geoip-db-network-owner').check();
  await c.page.getByTestId('geoip-save').click();
  await expect(c.page.getByTestId('geoip-notice')).toContainText('Saved');
  await expect(c.page.getByTestId('geoip-city-state')).toContainText('Ready', { timeout: 30_000 });
  await expect(c.page.getByTestId('geoip-owner-state')).toContainText('Ready', { timeout: 30_000 });
  await c.ctx.close();
  // Lookups the stub upstream answers with 192.0.2.7: the log keeps the address, not the place.
  const names = Array.from({ length: 3 }, (_, i) => `loc${i}.cache.e2e.test`);
  for (const n of names) expect(await query(n)).toBe(0);
  const o = await open(browser, null, { mock: false });
  const asked: string[] = [];
  o.page.on('request', (r) => {
    if (r.url().includes('/api/v1/queries') && !r.url().includes('/stream')) asked.push(new URL(r.url()).search);
  });
  await o.page.goto('/#/queries?name=loc&match=substring&from=all');
  const cells = o.page.getByTestId('answer-cell');
  await expect(cells.first()).toHaveText('192.0.2.7', { timeout: 15_000 });
  // Off by default: the page asks for no place and shows none.
  await expect(o.page.getByTestId('locate-toggle')).not.toBeChecked();
  await expect(o.page.getByTestId('place')).toHaveCount(0);
  expect(asked.every((q) => !q.includes('locate')), `no locate yet: ${asked}`).toBe(true);
  // On: the country code beside the address, the city, owner and database on hover.
  await o.page.getByTestId('locate-toggle').check();
  await expect(o.page).toHaveURL(/locate=true/);
  await expect(o.page.getByTestId('place').first()).toHaveText(/IE/, { timeout: 15_000 });
  const title = (await o.page.getByTestId('place').first().getAttribute('title')) ?? '';
  expect(title).toContain('Dublin');
  expect(title).toContain('Example Hosting (AS64500)');
  expect(title).toMatch(/database test-city-lite \d{4}-\d{2}/);
  expect(asked.some((q) => q.includes('locate=true'))).toBe(true);
  await expect(o.page.getByTestId('locate-unavailable')).toHaveCount(0);
  // A search keeps the choice, and the node says the same through the API.
  await o.page.getByTestId('answer-filter').fill('192.0.2.7');
  await o.page.getByRole('button', { name: 'Search' }).click();
  await expect(o.page).toHaveURL(/locate=true/);
  await expect(o.page.getByTestId('place').first()).toHaveText(/IE/);
  const api = await (await o.page.request.get('/api/v1/queries?name=loc&locate=true&limit=5')).json();
  expect(api.items[0].location).toMatchObject({ country: 'IE', city: 'Dublin', asn: 64500, networkOwner: 'Example Hosting' });
  expect(api.items[0].location.db).toMatch(/^test-city-lite \d{4}-\d{2}$/);
  expect(api.locationUnavailable).toBeUndefined();
  const plain = await (await o.page.request.get('/api/v1/queries?name=loc&limit=5')).json();
  expect(plain.items[0].location, 'the stored row has no place').toBeUndefined();
  // Live: a row that arrives is placed by the stream (the first lookup of the address is the stream's own).
  await o.page.getByRole('switch', { name: 'Live' }).check();
  await expect(o.page.getByText('streaming')).toBeVisible({ timeout: 15_000 });
  expect(await query('liveloc.cache.e2e.test')).toBe(0);
  await expect(o.page.getByTestId('place').first()).toHaveText(/IE/, { timeout: 15_000 });
  await expect(o.page.getByTestId('answer-cell').first()).toContainText('192.0.2.7');
  await o.page.getByRole('switch', { name: 'Live' }).uncheck();
  // The toggle has its help line.
  await o.page.getByRole('button', { name: 'Help: See where answers point' }).click();
  await expect(o.page.getByTestId('help-panel')).toContainText('Where answers point');
  expect(o.problems).toEqual([]);
  await o.ctx.close();
  // Back to the country file only, and no city or owner file on the disk (the later tests start from there).
  const back = await card(browser);
  for (const id of ['city', 'owner']) {
    await back.page.getByTestId(`geoip-${id}-delete`).click();
    await back.page.getByTestId(`geoip-${id}-delete-confirm`).click();
    await expect(back.page.getByTestId(`geoip-${id}-notice`)).toContainText('Deleted');
  }
  await back.page.getByTestId('geoip-db-city').uncheck();
  await back.page.getByTestId('geoip-db-network-owner').uncheck();
  await back.page.getByTestId('geoip-save').click();
  await expect(back.page.getByTestId('geoip-notice')).toContainText('Saved');
  await back.page.waitForTimeout(6_000);
  await back.ctx.close();
});

// REQ: OBS-902, NFR-003 (T26.10) - a file that is not a MaxMind-format database is refused with a code that
// says which check failed; and with GeoIP on, at least one database must stay switched on.
test('obs_902 admin sees a damaged city file refused', async ({ browser }) => {
  const o = await card(browser);
  cityBody = 'damaged';
  await o.page.getByTestId('geoip-db-network-owner').check();
  await o.page.getByTestId('geoip-db-city').check();
  await o.page.getByTestId('geoip-save').click();
  await expect(o.page.getByTestId('geoip-notice')).toContainText('Saved');
  // The network owner file is fine; the city file is refused and nothing of it is kept.
  await expect(o.page.getByTestId('geoip-owner-state')).toContainText('Ready', { timeout: 30_000 });
  await expect(o.page.getByTestId('geoip-owner-type')).toHaveText('Test-ASN-Lite');
  await expect(o.page.getByTestId('geoip-city-error')).toContainText('mmdb_no_marker', { timeout: 30_000 });
  await expect(o.page.getByTestId('geoip-city-error')).toContainText('not a MaxMind-format database');
  await expect(o.page.getByTestId('geoip-city-state')).toContainText('The last fetch failed');
  await expect(o.page.getByTestId('geoip-city-size')).toHaveCount(0);
  cityBody = 'good';
  // Nothing switched on is refused with the field's name.
  for (const t of ['geoip-db-country', 'geoip-db-city', 'geoip-db-network-owner']) await o.page.getByTestId(t).uncheck();
  await o.page.getByTestId('geoip-save').click();
  await expect(o.page.getByRole('alert')).toContainText('map.geoip.databases');
  // Back to the default: the country file only.
  await o.page.reload();
  await o.page.getByTestId('geoip-db-country').check();
  await o.page.getByTestId('geoip-db-city').uncheck();
  await o.page.getByTestId('geoip-db-network-owner').uncheck();
  await o.page.getByTestId('geoip-save').click();
  await expect(o.page.getByTestId('geoip-notice')).toContainText('Saved');
  await expect(o.page.getByTestId('geoip-city')).toHaveCount(0);
  await expect(o.page.getByTestId('geoip-owner')).toHaveCount(0);
  for (let i = o.problems.length - 1; i >= 0; i--) if (/status of [45]\d\d \(/.test(o.problems[i])) o.problems.splice(i, 1);
  expect(o.problems).toEqual([]);
  await o.ctx.close();
});

test('obs_902 viewer sees geoip read-only', async ({ browser }) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await page.goto('/#/settings?tab=queries');
  await page.getByLabel('Username', { exact: true }).fill(VIEWER.user);
  await page.getByLabel('Password', { exact: true }).fill(VIEWER.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByTestId('geoip-card')).toBeVisible({ timeout: 30_000 });
  // The status and the attribution are shown; no control is.
  await expect(page.getByTestId('geoip-state')).toContainText('Ready');
  await expect(page.getByTestId('geoip-attribution')).toContainText('DB-IP.com');
  await expect(page.getByTestId('geoip-readonly')).toContainText('Only an admin changes this');
  for (const id of GEOIP_CONTROLS) await expect(page.getByTestId(id)).toHaveCount(0);
  await ctx.close();
});

test('obs_902 operator sees geoip read-only', async ({ browser }) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  const problems: string[] = [];
  page.on('pageerror', (e) => problems.push(`page error: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error' && !problemFilter(m.text())) problems.push(`console: ${m.text()}`);
  });
  await page.goto('/#/settings?tab=queries');
  await page.getByLabel('Username', { exact: true }).fill(OPERATOR.user);
  await page.getByLabel('Password', { exact: true }).fill(OPERATOR.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByTestId('geoip-card')).toBeVisible({ timeout: 30_000 });
  // The status is shown; no control is.
  await expect(page.getByTestId('geoip-state')).toContainText('Ready');
  await expect(page.getByTestId('geoip-readonly')).toContainText('Only an admin changes this');
  for (const id of GEOIP_CONTROLS) await expect(page.getByTestId(id)).toHaveCount(0);
  // The server says no whatever a script does: not the toggle, not the actions, nor a bare PUT of `[map]` that touches it.
  const csrf = (await (await ctx.request.get('/api/v1/auth/status')).json()).csrfToken as string;
  const h = { 'x-csrf-token': csrf };
  expect((await ctx.request.post('/api/v1/map/geoip/update', { headers: h })).status()).toBe(403);
  expect((await ctx.request.delete('/api/v1/map/geoip', { headers: h })).status()).toBe(403);
  const turnOff = await ctx.request.put('/api/v1/map-settings/default', { headers: h, data: { geoip: { enabled: false } } });
  expect(turnOff.status()).toBe(403);
  expect(await turnOff.text()).toContain('geoip');
  // The thresholds are the operator's: a PUT that leaves `geoip` out changes them and keeps the database settings.
  const thresholds = await ctx.request.put('/api/v1/map-settings/default', { headers: h, data: { warn_slow_pct: 12 } });
  expect(thresholds.status(), await thresholds.text()).toBe(200);
  const entry = await (await ctx.request.get('/api/v1/map-settings/default')).json();
  expect(entry.definition.warn_slow_pct).toBe(12);
  expect(entry.definition.geoip.enabled, 'the database settings were kept').toBe(true);
  // Going back to the file's `[map]` would also take the database settings back to the file's: an admin's, so 403.
  const revert = await ctx.request.delete('/api/v1/map-settings/default', { headers: h });
  expect(revert.status()).toBe(403);
  expect(await revert.text()).toContain('geoip');
  // On the world view, an operator is told to ask an admin (mocked: geoip off).
  await page.route(/\/api\/v1\/map\/world(\?.*)?$/, (route) =>
    route.fulfill({ json: { available: false, reason: 'geoip_off', updatedAt: '2026-11-18T12:00:00.000Z', windowSecs: 60, regions: [], markers: [], unplacedUpstreams: 0, unlocated: { count: 0 } } }),
  );
  await page.goto('/#/world');
  await expect(page.getByTestId('world-ask-admin')).toBeVisible();
  await expect(page.getByTestId('world-setting-link')).toHaveCount(0);
  for (let i = problems.length - 1; i >= 0; i--) if (/status of [45]\d\d \(/.test(problems[i])) problems.splice(i, 1);
  expect(problems).toEqual([]);
  await ctx.close();
});

// REQ: OBS-902, NFR-001 (T26.9) - an operator reads the limits and cannot change them or run a check.
test('obs_902 operator sees geoip limits read-only', async ({ browser }) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await page.goto('/#/settings?tab=queries');
  await page.getByLabel('Username', { exact: true }).fill(OPERATOR.user);
  await page.getByLabel('Password', { exact: true }).fill(OPERATOR.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByTestId('geoip-card')).toBeVisible({ timeout: 30_000 });
  const limits = page.getByTestId('geoip-limits-readonly');
  await expect(limits).toContainText('largest file 2GiB');
  await expect(limits).toContainText('write rate 8MiB');
  await expect(limits).toContainText('keep it up to 256 MiB');
  for (const id of GEOIP_CONTROLS) await expect(page.getByTestId(id)).toHaveCount(0);
  // The server refuses whatever a script does: the check, and a change of a limit.
  const csrf = (await (await ctx.request.get('/api/v1/auth/status')).json()).csrfToken as string;
  const h = { 'x-csrf-token': csrf };
  expect((await ctx.request.post('/api/v1/map/geoip/check', { headers: h })).status()).toBe(403);
  const raise = await ctx.request.put('/api/v1/map-settings/default', { headers: h, data: { geoip: { max_size: '4GiB' } } });
  expect(raise.status()).toBe(403);
  expect(await raise.text()).toContain('geoip');
  const entry = await (await ctx.request.get('/api/v1/map-settings/default')).json();
  expect(entry.definition.geoip.max_size, 'the limit was not changed').toBe('2GiB');
  await ctx.close();
});

// REQ: UPS-009, OBS-902 (T26.8) - a download that failed because one of the node's own lists blocks the
// source's host names the list and the host, and an operator may allow the name (a quick rule, audited
// like any change); a viewer reads it and is told who can.
test('obs_902 geoip card names a block by our own list', async ({ browser }) => {
  const failed = {
    enabled: true,
    state: 'failed',
    rows: 0,
    sizeBytes: 0,
    old: false,
    attribution: 'IP geolocation by DB-IP.com (CC BY 4.0)',
    lastError: 'blocked_by_own_list',
    blockedHost: 'download.db-ip.com',
    blockedList: 'Ads and trackers',
  };
  const mock = async (page: Page) => {
    await page.route(/\/api\/v1\/map\/geoip$/, (route) => (route.request().method() === 'GET' ? route.fulfill({ json: failed }) : route.fallback()));
  };
  // The admin: the list and the host are named, and the action sends one allow rule for the host.
  const admin = await open(browser, null, { mock: false });
  await mock(admin.page);
  const rule: unknown[] = [];
  await admin.page.route(/\/api\/v1\/rules\/own-fetch-download-db-ip-com$/, async (route) => {
    rule.push(route.request().postDataJSON());
    await route.fulfill({ json: { impact: 'Allowed.', warnings: [] } });
  });
  await admin.page.goto('/#/settings?tab=queries');
  await expect(admin.page.getByTestId('geoip-card')).toBeVisible();
  await expect(admin.page.getByTestId('geoip-own-block-list')).toHaveText('Ads and trackers');
  await expect(admin.page.getByTestId('geoip-own-block-host')).toHaveText('download.db-ip.com');
  await admin.page.getByTestId('geoip-own-block-allow').click();
  await expect(admin.page.getByTestId('geoip-own-block-allowed')).toBeVisible();
  expect(rule).toEqual([expect.objectContaining({ action: 'allow', domain: 'download.db-ip.com' })]);
  await admin.ctx.close();
  // A viewer reads the same words and has no action.
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await mock(page);
  await page.goto('/#/settings?tab=queries');
  await page.getByLabel('Username', { exact: true }).fill(VIEWER.user);
  await page.getByLabel('Password', { exact: true }).fill(VIEWER.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByTestId('geoip-own-block-list')).toHaveText('Ads and trackers', { timeout: 30_000 });
  await expect(page.getByTestId('geoip-own-block-allow')).toHaveCount(0);
  await expect(page.getByTestId('geoip-own-block-ask')).toContainText('An operator can allow this name');
  await ctx.close();
});

test('obs_902 world view by country against the real node', async ({ browser }) => {
  // The database is ready (the card test installed it). Lookups for names under `cache.e2e.test`
  // go to the stub upstream, which answers 192.0.2.7: the source file above puts that in IE. A
  // first lookup is a miss (answered by the upstream), the second a cache hit: both record it.
  const o = await open(browser, null, { mock: false });
  const names = Array.from({ length: 8 }, (_, i) => `w${i}.cache.e2e.test`);
  for (const n of names) expect(await query(n)).toBe(0);
  for (const n of names) expect(await query(n)).toBe(0);
  let world: World | undefined;
  await expect
    .poll(
      async () => {
        const r = await o.page.request.get('/api/v1/map/world');
        world = (await r.json()) as World;
        return world.available ? world.regions.find((x) => x.cc === 'IE')?.count : 0;
      },
      { timeout: 30_000 },
    )
    .toBeGreaterThan(0);
  expect(world).toMatchObject({ available: true });
  expect(world?.reason ?? null).toBeNull();
  const ie = world?.regions.find((x) => x.cc === 'IE');
  expect(ie?.count, 'the 16 lookups, a sample of them at most').toBeLessThanOrEqual(400);
  // The page draws it: an arc to Ireland and a row in the table.
  await goWorld(o);
  await expect(o.page.locator('[data-country="IE"]')).toHaveCount(1);
  await expect(o.page.locator('[data-arc="IE"]')).toHaveCount(1);
  await o.page.goto('/#/world?view=table');
  await expect(o.page.getByTestId('world-table')).toContainText('IE');
  expect(o.problems).toEqual([]);
  await o.ctx.close();
});

// ================================================================== located rows, cities and owners (T26.12)
// REQ: OBS-902 (T26.12) - what the Query log says when a page asked to be placed cannot be: the words for each reason
// the API gives, and a link to the setting only where an admin's setting is the way out.
test('obs_902 query log says why destinations are not placed', async ({ browser }) => {
  const row = (answer: string | null) => ({
    time: '2026-11-18T12:00:00.000Z', tsUnixMicros: 1_795_000_000_000_000, client: '198.51.100.20', name: 'a.example', qtype: 'A', status: 'forwarded',
    rcode: 'NOERROR', proto: 'udp', totalMs: 1, upstreamMs: 0.5, responseBytes: 40, answers: 1, ...(answer ? { answer } : {}),
  });
  for (const [reason, words, link] of [
    ['geoip_off', 'GeoIP is off', true],
    ['geoip_missing', 'not on this node yet', true],
    ['privacy', 'Privacy level above 0', false],
    ['budget', 'Some destinations were not placed', false],
  ] as const) {
    const o = await open(browser, null, { mock: false });
    await o.page.route(/\/api\/v1\/queries(\?.*)?$/, (route) =>
      route.fulfill({ json: { items: [row('192.0.2.7'), row(null)], scanned: { segments: 1, blocksRead: 1, blocksTotal: 1, rowsScanned: 2 }, locationUnavailable: reason } }),
    );
    await o.page.goto('/#/queries?from=all&locate=true');
    await expect(o.page.getByTestId('locate-unavailable')).toContainText(words, { timeout: 15_000 });
    await expect(o.page.getByTestId('locate-unavailable')).toHaveAttribute('data-reason', reason);
    await expect(o.page.getByTestId('locate-setting-link')).toHaveCount(link ? 1 : 0);
    await expect(o.page.getByTestId('place')).toHaveCount(0);
    // Without the toggle the page says nothing of it.
    await o.page.goto('/#/queries?from=all');
    await expect(o.page.getByTestId('answer-cell').first()).toHaveText('192.0.2.7');
    await expect(o.page.getByTestId('locate-unavailable')).toHaveCount(0);
    expect(o.problems).toEqual([]);
    await o.ctx.close();
  }
});

// REQ: OBS-902 (T26.12) - the notice stays while an earlier page's rows are unplaced, and goes with them on Live.
test('obs_902 query log keeps the unplaced notice across Older and drops it on Live', async ({ browser }) => {
  const row = (name: string) => ({
    time: '2026-11-18T12:00:00.000Z', tsUnixMicros: 1_795_000_000_000_000, client: '198.51.100.20', name, qtype: 'A', status: 'forwarded',
    rcode: 'NOERROR', proto: 'udp', totalMs: 1, upstreamMs: 0.5, responseBytes: 40, answers: 1, answer: '192.0.2.7',
  });
  const scanned = { segments: 1, blocksRead: 1, blocksTotal: 1, rowsScanned: 1 };
  const o = await open(browser, null, { mock: false });
  await o.page.route(/\/api\/v1\/queries(\?.*)?$/, (route) => {
    const older = route.request().url().includes('cursor=');
    return route.fulfill({ json: older ? { items: [row('b.example')], scanned } : { items: [row('a.example')], scanned, nextCursor: 'c1', locationUnavailable: 'budget' } });
  });
  await o.page.goto('/#/queries?from=all&locate=true');
  await expect(o.page.getByTestId('locate-unavailable')).toHaveAttribute('data-reason', 'budget', { timeout: 15_000 });
  await o.page.getByRole('button', { name: 'Older' }).click();
  await expect(o.page.getByTestId('answer-cell')).toHaveCount(2);
  await expect(o.page.getByTestId('locate-unavailable')).toHaveAttribute('data-reason', 'budget');
  await o.page.getByRole('switch', { name: 'Live' }).check();
  await expect(o.page.getByTestId('locate-unavailable')).toHaveCount(0);
  await o.ctx.close();
});

// REQ: OBS-902 (T26.12) - text from a database file is shown as text: a place whose name is markup is not parsed.
test('obs_902 query log shows place names as text', async ({ browser }) => {
  const o = await open(browser, null, { mock: false });
  const evil = '<img src=x onerror="window.__pwned=1">Dublin';
  await o.page.route(/\/api\/v1\/queries(\?.*)?$/, (route) =>
    route.fulfill({
      json: {
        items: [
          {
            time: '2026-11-18T12:00:00.000Z', tsUnixMicros: 1_795_000_000_000_000, client: '198.51.100.20', name: 'a.example', qtype: 'A', status: 'forwarded',
            rcode: 'NOERROR', proto: 'udp', totalMs: 1, upstreamMs: 0.5, responseBytes: 40, answers: 1, answer: '192.0.2.7',
            location: { country: 'IE', city: evil, networkOwner: '<b>Owner</b>', asn: 64500, db: 'test 2026-11' },
          },
        ],
        scanned: { segments: 1, blocksRead: 1, blocksTotal: 1, rowsScanned: 1 },
      },
    }),
  );
  await o.page.goto('/#/queries?from=all&locate=true');
  await expect(o.page.getByTestId('place')).toHaveText(/IE/, { timeout: 15_000 });
  await expect(o.page.getByTestId('place')).toHaveAttribute('title', new RegExp('<b>Owner</b> \\(AS64500\\)'));
  await expect(o.page.locator('table.log img')).toHaveCount(0);
  expect(await o.page.evaluate(() => (window as unknown as { __pwned?: number }).__pwned)).toBeUndefined();
  expect(o.problems).toEqual([]);
  await o.ctx.close();
});

const withCities = (): World =>
  world({
    regions: [
      { cc: 'US', name: 'US', qps: 8, count: 480, slowPct: 4, health: 'green', cities: [
        { name: 'Ashburn', lat: 39.04, lon: -77.49, weighted: 400 },
        { name: 'San Francisco', lat: 37.77, lon: -122.42, weighted: 80 },
      ] },
      { cc: 'IE', name: 'IE', qps: 0.5, count: 30, slowPct: 0, health: 'idle', cities: [{ name: 'Dublin', lat: 53.35, lon: -6.26, weighted: 30 }] },
      { cc: 'DE', name: 'DE', qps: 2, count: 120, slowPct: 22, health: 'yellow' },
    ],
  });

// REQ: OBS-902 (T26.12, ADR-1122 section 6) - with a city database the world view has a Cities layer: a dot at each
// city, bigger for more lookups, switched by a layer control and listed in the table; without one it says what is
// missing. A city's name is text, never markup.
test('obs_902 world view city layer', async ({ browser }) => {
  const o = await open(browser, withCities());
  await goWorld(o);
  await expect(o.page.locator('[data-city]')).toHaveCount(3);
  await expect(o.page.locator('[data-city="Ashburn"]')).toHaveAttribute('aria-label', /Ashburn, United States: 400 lookups/);
  // Bigger for more lookups.
  const r = async (n: string) => Number(await o.page.locator(`[data-city="${n}"]`).getAttribute('r'));
  expect(await r('Ashburn')).toBeGreaterThan(await r('Dublin'));
  expect(await r('Dublin')).toBeGreaterThanOrEqual(2);
  expect(await r('Ashburn')).toBeLessThanOrEqual(5);
  // The layer switch is in the URL; the arcs stay.
  await expect(o.page.getByTestId('cities-note')).toHaveCount(0);
  await o.page.getByTestId('layer-cities').uncheck();
  await expect(o.page.locator('[data-city]')).toHaveCount(0);
  await expect(o.page).toHaveURL(/cities=0/);
  await expect(o.page.locator('[data-arc]')).toHaveCount(3);
  await o.page.getByTestId('layer-cities').check();
  await expect(o.page.locator('[data-city]')).toHaveCount(3);
  // The table lists them, busiest first, with the country.
  await o.page.getByTestId('view-table').click();
  const rows = o.page.locator('[data-city-row]');
  await expect(rows).toHaveCount(3);
  await expect(rows.nth(0)).toContainText('Ashburn');
  await expect(rows.nth(0)).toContainText('United States');
  await expect(rows.nth(2)).toContainText('Dublin');
  // The layer's help line.
  await o.page.getByRole('button', { name: 'Help: Show cities on the world view' }).first().click();
  await expect(o.page.getByTestId('help-panel')).toContainText('city database');
  expect(o.problems).toEqual([]);
  await o.ctx.close();

  // Without a city database: no layer switch, and the page says what turns it on.
  const none = await open(browser, world());
  await goWorld(none);
  await expect(none.page.locator('[data-city]')).toHaveCount(0);
  await expect(none.page.getByTestId('layer-cities')).toHaveCount(0);
  await expect(none.page.getByTestId('cities-note')).toContainText('needs the city database');
  expect(none.problems).toEqual([]);
  await none.ctx.close();

  // A name that is markup is drawn and listed as text.
  const evil = '<img src=x onerror="window.__pwned=1">Dublin';
  const w = withCities();
  (w.regions[1].cities ?? [])[0].name = evil;
  const bad = await open(browser, w);
  await goWorld(bad);
  await expect(bad.page.locator('[data-city-cc="IE"]')).toHaveAttribute('aria-label', /<img src=x onerror="window.__pwned=1">Dublin, Ireland/);
  await bad.page.getByTestId('view-table').click();
  await expect(bad.page.locator('[data-city-row]').nth(2)).toContainText(evil);
  await expect(bad.page.locator('[data-testid="world-table"] img')).toHaveCount(0);
  expect(await bad.page.evaluate(() => (window as unknown as { __pwned?: number }).__pwned)).toBeUndefined();
  expect(bad.problems).toEqual([]);
  await bad.ctx.close();
});

// REQ: OBS-902 (T26.12, ADR-1122 section 6) - with a network owner database the world view has an Owners table: AS
// number, owner, lookups and the share that was slow, busiest first; without one it says so; a node whose time ran
// out says the lists can be short. A name is text.
test('obs_902 world view owners table', async ({ browser }) => {
  const owners = [
    { asn: 15133, name: 'Edgecast', weighted: 400, slow: 40 },
    { asn: 54113, name: '<b>Fastly</b>', weighted: 90, slow: 0 },
  ];
  const o = await open(browser, withCities());
  o.world.body = { ...withCities(), owners, partial: true };
  await goWorld(o);
  await expect(o.page.getByTestId('world-partial')).toContainText('ran out of time');
  await o.page.getByTestId('view-owners').click();
  await expect(o.page).toHaveURL(/view=owners/);
  const table = o.page.getByTestId('world-owners');
  await expect(table).toBeVisible();
  const rows = table.locator('[data-owner-row]');
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0)).toContainText('AS15133');
  await expect(rows.nth(0)).toContainText('Edgecast');
  await expect(rows.nth(0)).toContainText('400');
  await expect(rows.nth(0)).toContainText('10%');
  await expect(rows.nth(1)).toContainText('<b>Fastly</b>');
  await expect(table.locator('b')).toHaveCount(0);
  await o.page.getByRole('button', { name: 'Help: See who owns the networks' }).click();
  await expect(o.page.getByTestId('help-panel')).toContainText('network owner database');
  await o.page.keyboard.press('Escape');
  await expect(o.page.getByTestId('help-panel')).toHaveCount(0);
  // Map and Table are the same page: the tabs switch, the URL keeps the choice.
  await o.page.getByTestId('view-map').click();
  await expect(o.page.getByTestId('world-figure')).toBeVisible();
  expect(o.problems).toEqual([]);
  await o.ctx.close();

  // No owners: the tab says why, with the admin's link.
  const none = await open(browser, world());
  await goWorld(none, '#/world?view=owners');
  await expect(none.page.getByTestId('owners-empty')).toContainText('network owner database is not on');
  await expect(none.page.getByTestId('owners-empty').getByRole('link')).toBeVisible();
  await expect(none.page.getByTestId('world-partial')).toHaveCount(0);
  expect(none.problems).toEqual([]);
  await none.ctx.close();
});

test('obs_902 admin deletes the database', async ({ browser }) => {
  const o = await card(browser);
  await expect(o.page.getByTestId('geoip-state')).toContainText('Ready');
  // The confirmation: cancelling keeps it.
  await o.page.getByTestId('geoip-delete').click();
  await expect(o.page.getByTestId('geoip-delete-confirm')).toBeVisible();
  await o.page.getByTestId('geoip-delete-cancel').click();
  await expect(o.page.getByTestId('geoip-delete-confirm')).toHaveCount(0);
  await expect(o.page.getByTestId('geoip-state')).toContainText('Ready');
  // Confirming removes the file; nothing is fetched again until an admin asks, and the world view says it is missing.
  const before = hits;
  await o.page.getByTestId('geoip-delete').click();
  await o.page.getByTestId('geoip-delete-confirm').click();
  await expect(o.page.getByTestId('geoip-notice')).toContainText('Deleted');
  await expect(o.page.getByTestId('geoip-state')).toContainText('no database on this node yet');
  await expect(o.page.getByTestId('geoip-size')).toHaveCount(0);
  await o.page.waitForTimeout(7_000); // longer than the node's own look at the settings (5 s)
  expect(hits, 'it was not fetched again').toBe(before);
  await o.page.goto('/#/world');
  await expect(o.page.getByTestId('world-unavailable')).toHaveAttribute('data-reason', 'geoip_missing');
  // Download brings it back (after a check of the size, T26.9); then turning it off stops everything and the
  // world view says it is off.
  await o.page.goto('/#/settings?tab=queries');
  await o.page.getByTestId('geoip-check-btn').click();
  await expect(o.page.getByTestId('geoip-check-verdict')).toContainText('can go ahead');
  await o.page.getByTestId('geoip-update').click();
  await expect(o.page.getByTestId('geoip-state')).toContainText('Ready', { timeout: 30_000 });
  await o.page.getByTestId('geoip-toggle').uncheck();
  await o.page.getByTestId('geoip-save').click();
  await expect(o.page.getByTestId('geoip-state')).toContainText('Off');
  const off = hits;
  await o.page.waitForTimeout(6_000);
  expect(hits).toBe(off);
  await o.page.goto('/#/world');
  await expect(o.page.getByTestId('world-unavailable')).toHaveAttribute('data-reason', 'geoip_off');
  expect(o.problems).toEqual([]);
  await o.ctx.close();
});

test('obs_902_obs_901 the GeoIP and Network map cards never save over each other', async ({ browser }) => {
  // Both cards write the one `[map]` entry, side by side on Query handling: each save keeps what the other just saved.
  const o = await card(browser);
  const p = o.page;
  const slow = (v: string) => p.getByRole('spinbutton', { name: 'Warning when this % of answers are slow', exact: true }).fill(v);
  const apply = async () => {
    await p.getByRole('button', { name: 'Check', exact: true }).click();
    await expect(p.getByTestId('entry-preview')).toBeVisible();
    await p.getByRole('button', { name: 'Apply' }).click();
  };
  const entry = async () => (await (await p.request.get('/api/v1/map-settings/default')).json()).definition;
  const mapCard = p.getByTestId('editor-map');
  await mapCard.getByRole('button', { name: 'Edit' }).click();
  await slow('13');
  await apply();
  await expect(mapCard.getByTestId('entry-row')).toContainText('13% slow');
  // A GeoIP save right after (well inside the card's 10 s poll) keeps the new threshold.
  await p.getByTestId('geoip-home').fill('de');
  await p.getByTestId('geoip-save').click();
  await expect(p.getByTestId('geoip-notice')).toContainText('Saved');
  expect(await entry()).toMatchObject({ warn_slow_pct: 13, geoip: { home_country: 'DE' } });
  // And the map card, read again after that save, keeps the GeoIP settings.
  await mapCard.getByRole('button', { name: 'Edit' }).click();
  await slow('14');
  await apply();
  await expect(mapCard.getByTestId('entry-row')).toContainText('14% slow');
  expect(await entry()).toMatchObject({ warn_slow_pct: 14, geoip: { home_country: 'DE' } });
  const csrf = (await (await p.request.get('/api/v1/auth/status')).json()).csrfToken as string;
  expect((await p.request.delete('/api/v1/map-settings/default', { headers: { 'x-csrf-token': csrf } })).status()).toBe(200);
  expect(o.problems).toEqual([]);
  await o.ctx.close();
});

test('obs_902 admin uploads an mmdb', async ({ browser }) => {
  const o = await card(browser);
  const p = o.page;
  await p.getByTestId('geoip-toggle').check();
  await p.getByTestId('geoip-db-country').check();
  await p.getByTestId('geoip-db-city').check();
  await p.getByTestId('geoip-save').click();
  await expect(p.getByTestId('geoip-notice')).toContainText('Saved');
  await expect(p.getByTestId('geoip-city')).toBeVisible({ timeout: 30_000 });
  const buf = mmdb('Upload-City-Test', [
    { cidr: '8.8.8.0/24', record: city('US', 'Mountain View', 37.4, -122.1) },
    { cidr: '192.0.2.0/24', record: city('IE', 'Dublin', 53.3, -6.3) },
  ]);
  await p.getByTestId('geoip-city-upload-input').setInputFiles({
    name: 'upload-city.mmdb',
    mimeType: 'application/octet-stream',
    buffer: buf,
  });
  await expect(p.getByTestId('geoip-city-notice')).toContainText('Uploaded and verified', { timeout: 30_000 });
  await expect(p.getByTestId('geoip-city-state')).toContainText('Ready', { timeout: 30_000 });
  await expect(p.getByTestId('geoip-city-type')).toContainText('Upload-City-Test');
  const st = await (await p.request.get('/api/v1/map/geoip')).json();
  const cityEntry = (st.editions as Array<{ edition: string; state: string; databaseType?: string }>).find((e) => e.edition === 'city');
  expect(cityEntry?.state).toBe('ready');
  expect(cityEntry?.databaseType).toBe('Upload-City-Test');
  expect(o.problems).toEqual([]);
  await o.ctx.close();
});

test('obs_902 admin sets a licensed provider', async ({ browser }) => {
  const o = await card(browser);
  const p = o.page;
  await p.getByTestId('geoip-toggle').check();
  await p.getByTestId('geoip-db-country').check();
  await p.getByTestId('geoip-db-city').check();
  await p.getByTestId('geoip-provider').selectOption('maxmind');
  await p.getByTestId('geoip-account-id').fill(MAXMIND_ACCOUNT);
  const secret = p.getByTestId('geoip-license-key');
  await secret.getByLabel('MaxMind licence key', { exact: true }).fill(MAXMIND_KEY);
  await secret.getByRole('button', { name: 'Save secret' }).click();
  await expect(secret).toHaveAttribute('data-mode', 'set', { timeout: 30_000 });
  await expect(p.getByTestId('geoip-save')).toBeEnabled();
  await p.getByTestId('geoip-save').click();
  await expect(p.getByTestId('geoip-notice')).toContainText('Saved');
  await p.getByTestId('geoip-check-btn').click();
  await expect(p.getByTestId('geoip-check-verdict')).toContainText('can go ahead', { timeout: 30_000 });
  await p.getByTestId('geoip-update').click();
  await expect(p.getByTestId('geoip-state')).toContainText('Ready', { timeout: 30_000 });
  await expect(p.getByTestId('geoip-attribution')).toContainText('MaxMind');
  await expect(p.getByTestId('geoip-attribution')).toContainText('https://www.maxmind.com');
  await p.goto('/#/world');
  await expect(p.getByTestId('world-attribution')).toContainText('MaxMind', { timeout: 30_000 });
  expect(o.problems).toEqual([]);
  await o.ctx.close();
});

test('obs_902 operator sees no key', async ({ browser }) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  const problems: string[] = [];
  page.on('pageerror', (e) => problems.push(`page error: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error' && !problemFilter(m.text())) problems.push(`console: ${m.text()}`);
  });
  await page.goto('/#/settings?tab=queries');
  await page.getByLabel('Username', { exact: true }).fill(OPERATOR.user);
  await page.getByLabel('Password', { exact: true }).fill(OPERATOR.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByTestId('geoip-card')).toBeVisible({ timeout: 30_000 });
  await expect(page.getByTestId('geoip-readonly')).toContainText('MaxMind');
  for (const id of ['geoip-license-key', 'geoip-account-id', 'geoip-upload-btn', 'geoip-city-upload-btn', 'geoip-owner-upload-btn']) {
    await expect(page.getByTestId(id)).toHaveCount(0);
  }
  expect(await page.locator('body').innerText()).not.toContain(MAXMIND_KEY);
  const statusJson = JSON.stringify(await (await ctx.request.get('/api/v1/map/geoip')).json());
  expect(statusJson).not.toContain(MAXMIND_KEY);
  const opCsrf = (await (await ctx.request.get('/api/v1/auth/status')).json()).csrfToken as string;
  const uploadRes = await ctx.request.put('/api/v1/map/geoip/file?edition=city', {
    headers: { 'x-csrf-token': opCsrf, 'content-type': 'application/octet-stream' },
    data: Buffer.from('denied'),
  });
  expect(uploadRes.status()).toBe(403);
  expect(problems).toEqual([]);
  await ctx.close();

  // Restore defaults and remove the test secret as admin.
  const adminCtx = await browser.newContext({ storageState: adminState });
  const csrf = (await (await adminCtx.request.get('/api/v1/auth/status')).json()).csrfToken as string;
  const h = { 'x-csrf-token': csrf };
  expect((await adminCtx.request.delete('/api/v1/map-settings/default', { headers: h })).status()).toBe(200);
  await adminCtx.request.delete('/api/v1/map/geoip', { headers: h });
  await adminCtx.request.delete('/api/v1/map/geoip?edition=city', { headers: h });
  expect((await adminCtx.request.delete('/api/v1/secrets/geoip.maxmind.license-key', { headers: h })).status()).toBe(200);
  await adminCtx.close();
});

// ================================================================== upstream groups

const six = (over: Partial<World> = {}): World =>
  world({
    available: false,
    reason: 'address_not_recorded',
    regions: [],
    markers: [
      { name: 'resolver-a', cc: null, anycast: true, qps: 3, health: 'green' },
      { name: 'resolver-b', cc: null, anycast: true, qps: 2, health: 'green' },
      { name: 'imported-a', cc: null, anycast: true, qps: 0.5, health: 'yellow' },
      { name: 'imported-b', cc: null, anycast: true, qps: 0.1, health: 'idle' },
      { name: 'zone-a', cc: null, unplaced: 'private_address', qps: 1, health: 'green' },
      { name: 'zone-b', cc: null, unplaced: 'no_country', qps: 1, health: 'green' },
      { name: 'dns-us-1', cc: 'US', qps: 2, health: 'green' },
      { name: 'dns-us-2', cc: 'US', qps: 1, health: 'red' },
      { name: 'dns-de-1', cc: 'DE', qps: 1, health: 'green' },
    ],
    unplacedUpstreams: 2,
    ...over,
  });

const boxesOverlap = (a: { x: number; y: number; width: number; height: number }, b: { x: number; y: number; width: number; height: number }) =>
  a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height;

for (const [name, size] of [['1280', { width: 1280, height: 900 }], ['1920', { width: 1920, height: 1080 }], ['narrow', { width: 420, height: 900 }]] as const) {
  test(`obs_902 world view groups upstreams without overlapping labels at ${name}`, async ({ browser }) => {
    const o = await open(browser, six());
    await o.page.setViewportSize(size);
    await goWorld(o);
    const counts = o.page.getByTestId('world-summary');
    await expect(counts).toContainText('3 upstreams placed in 2 countries, 4 anycast, 2 not placed.');
    // The three groups, each upstream once, with its rate and state in words.
    const any = o.page.getByTestId('world-group-anycast');
    await expect(any).toContainText('Anycast (no single location)');
    await expect(any.locator('[data-anycast-row]')).toHaveCount(4);
    await expect(any.locator('[data-anycast-row="imported-a"]')).toContainText('degraded');
    const np = o.page.getByTestId('world-group-unplaced');
    await expect(np.locator('[data-unplaced-row]')).toHaveCount(2);
    await expect(np.locator('[data-unplaced-row="zone-a"]')).toContainText('Private address');
    await expect(np.locator('[data-unplaced-row="zone-b"]')).toContainText('Not in the country database');
    const on = o.page.getByTestId('world-group-countries');
    await expect(on.locator('[data-country-row="US"] [data-upstream-row]')).toHaveCount(2);
    await expect(on.locator('[data-country-row="DE"] [data-upstream-row]')).toHaveCount(1);
    // Two points on the map, not nine; none of the anycast or unplaced ones is a point.
    await expect(o.page.locator('[data-marker]')).toHaveCount(2);
    await expect(o.page.locator('[data-marker="US"]')).toHaveAttribute('data-count', '2');
    // No label of the map overlaps another (bounding boxes of the point labels).
    const boxes = await o.page.locator('svg [data-testid="marker-label"], svg .cc, svg .home text').evaluateAll((els) =>
      els.map((e) => {
        const r = e.getBoundingClientRect();
        return { x: r.x, y: r.y, width: r.width, height: r.height };
      }),
    );
    expect(boxes.length).toBeGreaterThanOrEqual(2);
    for (let i = 0; i < boxes.length; i++) for (let j = i + 1; j < boxes.length; j++) expect(boxesOverlap(boxes[i], boxes[j]), `labels ${i} and ${j}`).toBe(false);
    // The label is the page's label size, whatever the width of the drawing.
    const px = await o.page.locator('svg [data-testid="marker-label"]').first().evaluate((e) => e.getBoundingClientRect().height);
    expect(px).toBeGreaterThan(8);
    expect(px).toBeLessThan(22);
    // Nothing runs past the window sideways.
    expect(await o.page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
    expect(o.problems).toEqual([]);
    await o.ctx.close();
  });
}

test('obs_902 the list is keyboard reachable and keyed to the map points', async ({ browser }) => {
  const o = await open(browser, six());
  await goWorld(o);
  const btn = o.page.locator('[data-country-row="US"] button');
  await btn.focus();
  await o.page.keyboard.press('Enter');
  await expect(btn).toHaveAttribute('aria-pressed', 'true');
  await expect(o.page.locator('[data-marker="US"]')).toHaveClass(/active/);
  await o.page.keyboard.press('Enter');
  await expect(btn).toHaveAttribute('aria-pressed', 'false');
  await o.ctx.close();
});

test('obs_902 your network is drawn only when a home country is set', async ({ browser }) => {
  const o = await open(browser, six());
  await goWorld(o);
  await expect(o.page.getByTestId('world-home')).toHaveCount(0);
  await expect(o.page.getByTestId('world-home-note')).toContainText('No home country is set');
  // An admin gets the way to the setting, and the link lands on the Home country field itself.
  await expect(o.page.getByTestId('world-set-location')).toHaveText('Set your home country');
  await o.page.getByTestId('world-set-location').click();
  // The address carries the link's tab; the `focus` mark is taken off after use (checked below), so it
  // is not asserted here: that would race with the card removing it.
  await expect(o.page).toHaveURL(/#\/settings\?tab=queries/);
  const home = o.page.getByTestId('geoip-home');
  await expect(home).toBeFocused();
  await expect(home).toBeInViewport();
  await expect(o.page.getByTestId('geoip-card')).toHaveClass(/marked/);
  // The focus mark is taken off the address after use, so a reload does not repeat it.
  await expect(o.page).not.toHaveURL(/focus=/);
  // Setting a code there is the change: the World view then draws the home point and stops offering the link.
  await home.fill('de');
  await o.page.getByTestId('geoip-save').click();
  await expect(o.page.getByTestId('geoip-notice')).toBeVisible();
  await expect(home).toHaveValue('DE');
  // With a home country the marker is on the map, on land, inside the drawing.
  o.world.body = six({ homeCountry: 'DE' });
  await goWorld(o);
  await expect(o.page.getByTestId('world-home')).toHaveCount(1);
  await expect(o.page.getByTestId('world-home')).toContainText('Germany (home)');
  await expect(o.page.getByTestId('world-home-note')).toHaveCount(0);
  const inside = await o.page.evaluate(() => {
    const svg = document.querySelector('[data-testid="world-figure"] svg')!.getBoundingClientRect();
    const h = document.querySelector('[data-testid="world-home"] circle')!.getBoundingClientRect();
    return h.y > svg.y && h.y + h.height < svg.y + svg.height * 0.9;
  });
  expect(inside).toBe(true);
  expect(o.problems).toEqual([]);
  await o.ctx.close();
});

// ================================================================== sizes

test('obs_902 the world chunk is at most 30 KiB and dist at most 600 KiB gzipped', () => {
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
  // The build leaves each text file as its `.gz`: the sizes on disk are the gzipped sizes. The chunk is the
  // page, its styles, and the code it shares with the network map; the world data is inside the page's file.
  const chunk = files.filter((f) => /^assets\/(World|map)-.*\.(js|css)\.gz$/.test(f.rel));
  expect(chunk.length, 'the world chunk, its styles and the shared map code').toBeGreaterThanOrEqual(3);
  const chunkBytes = chunk.reduce((s, f) => s + f.size, 0);
  const total = files.reduce((s, f) => s + f.size, 0);
  const data = gzipSync(readFileSync(resolve(process.cwd(), 'src/lib/world-data.ts')), { level: 9 }).length;
  console.log(`world chunk ${(chunkBytes / 1024).toFixed(1)} KiB gzipped, world data ${(data / 1024).toFixed(1)} KiB gzipped, dist total ${(total / 1024).toFixed(1)} KiB gzipped`);
  expect(chunkBytes).toBeLessThanOrEqual(30 * 1024);
  expect(data, 'the world data on its own (ADR-958 section 8: at most 12 KiB)').toBeLessThanOrEqual(12 * 1024);
  expect(total).toBeLessThanOrEqual(600 * 1024); // ADR-1200
  // The main bundle doesn't carry the page or its data.
  const main = files.find((f) => /^assets\/index-.*\.js\.gz$/.test(f.rel));
  expect(main).toBeTruthy();
});

// ================================================================== the pure parts

const w0 = (over: Partial<World> = {}) => world(over);

test('obs_902 the land mask and the country table are whole', () => {
  expect(GRID).toMatchObject({ w: 180, h: 70, step: 2, lonMin: -180, latMax: 84 });
  expect(atob(LAND_MASK).length).toBe(Math.ceil((GRID.w * GRID.h) / 8));
  const path = landPath();
  const squares = path.split('M').length - 1;
  // Land is a fifth to a third of the grid between 84N and 56S.
  expect(squares).toBeGreaterThan(GRID.w * GRID.h * 0.15);
  expect(squares).toBeLessThan(GRID.w * GRID.h * 0.4);
  // Known countries have a point on the right side of the world, and a name.
  expect(countryName('nl')).toBe('Netherlands');
  expect(countryName('ZZ')).toBe('ZZ');
  const nl = countryPoint('NL');
  const au = countryPoint('AU');
  const us = countryPoint('US');
  expect(nl && au && us).toBeTruthy();
  expect(us!.x).toBeLessThan(nl!.x);
  expect(nl!.y).toBeLessThan(au!.y);
  expect(COUNTRY_DATA.split(';').length).toBeGreaterThan(230);
  // A projection stays inside the map.
  for (const [lon, lat] of [[-180, 84], [179.9, -55.9], [0, 0]]) {
    const p = project(lon, lat);
    expect(p.x).toBeGreaterThanOrEqual(0);
    expect(p.x).toBeLessThanOrEqual(MAP_W);
    expect(p.y).toBeGreaterThanOrEqual(0);
    expect(p.y).toBeLessThanOrEqual(80 + MAP_H);
  }
});

test('obs_902 arcs start at the home point and end at each country', () => {
  const placed = place(w0(), { maxAnimated: 2 });
  expect(placed.home.label).toBe('Your network');
  expect(placed.arcs.map((a) => a.cc).sort()).toEqual(['DE', 'IE', 'NL', 'US']);
  // Only the budget animates.
  expect(placed.arcs.filter((a) => a.animated)).toHaveLength(2);
  for (const a of placed.arcs) {
    expect(a.d.startsWith(`M${placed.home.x} ${placed.home.y}Q`)).toBe(true);
    expect(a.d.endsWith(`${a.x} ${a.y}`)).toBe(true);
    expect(a.width).toBeGreaterThanOrEqual(1);
    expect(a.width).toBeLessThanOrEqual(6);
  }
  // A home country starts the arcs there, named; a country that has no point is listed, not drawn.
  const home = place(w0({ homeCountry: 'NL', regions: [...w0().regions, { cc: 'XX', name: 'XX', qps: 1, count: 5, slowPct: 0, health: 'green' }] }), { maxAnimated: 9 });
  expect(home.home.label).toBe('Netherlands (home)');
  expect(home.unplaced.map((r) => r.cc)).toEqual(['XX']);
  const nl = home.arcs.find((a) => a.cc === 'NL')!;
  expect(nl.d).toContain('Q');
  // A longer way rises higher.
  const near = arcPath(100, 100, 120, 100);
  const far = arcPath(100, 100, 600, 100);
  expect(far.my).toBeLessThan(near.my);
});

test('obs_902 upstreams are grouped: one point per country, anycast and not placed apart', () => {
  const groups = groupUpstreams([
    { name: 'a', cc: 'US', qps: 1, health: 'green' },
    { name: 'b', cc: 'us', qps: 1, health: 'green' },
    { name: 'c', cc: 'US', qps: 1, health: 'yellow' },
    { name: 'any1', cc: null, anycast: true, qps: 1, health: 'green' },
    { name: 'zone', cc: null, unplaced: 'private_address', qps: 1, health: 'green' },
    { name: 'zz', cc: 'ZZ', qps: 1, health: 'green' },
    { name: 'nowhere', cc: 'XX', qps: 1, health: 'green' },
    { name: 'byname', cc: null, unplaced: 'host_name', qps: 1, health: 'idle' },
  ]);
  expect(groups.countries.map((c) => [c.cc, c.items.map((m) => m.name)])).toEqual([['US', ['a', 'b', 'c']]]);
  expect(groups.anycast.map((m) => m.name)).toEqual(['any1']);
  expect(groups.unplaced.map((u) => u.marker.name)).toEqual(['zone', 'zz', 'nowhere', 'byname']);
  expect(groups.unplaced[0].why).toContain('Private address');
  expect(groups.unplaced[1].why).toContain('country database');
  // One point for the three, its count and its worst state; nudged up when the country has an arc too.
  const pts = placeMarkers(groups);
  expect(pts).toHaveLength(1);
  expect(pts[0]).toMatchObject({ cc: 'US', count: 3, health: 'yellow' });
  expect(placeMarkers(groups, ['US'])[0].y).toBeLessThan(pts[0].y);
});

test('obs_902 each reason has its own words, and only the setting ones link to a setting', () => {
  expect(whyUnavailable(undefined)).toBeNull();
  const off = whyUnavailable('geoip_off')!;
  const missing = whyUnavailable('geoip_missing')!;
  const unrecorded = whyUnavailable('address_not_recorded')!;
  const privacy = whyUnavailable('privacy')!;
  expect([off.admin, missing.admin, unrecorded.admin, privacy.admin]).toEqual([true, true, false, false]);
  expect(new Set([off.title, missing.title, unrecorded.title, privacy.title]).size).toBe(4);
  expect(unrecorded.body).toContain('upstreams');
  expect(upstreamsOnly(w0({ regions: [] }))).toBe(true);
  expect(upstreamsOnly(w0())).toBe(false);
  expect(upstreamsOnly(w0({ regions: [], markers: [] }))).toBe(false);
});

// REQ: OBS-902 - the link the World view offers for a missing home country names the Home country field
// (GeoipCard reads `focus`), so the two cannot drift apart.
// REQ: OBS-902 (T26.12) - a place is worded from its fields (the hover of a destination), each reason a page or a
// live row can carry has its own words, and the Cities layer drops a coordinate that is not on the globe.
test('obs_902 a place and the reasons it is missing are worded', () => {
  expect(placeShort({ country: 'IE', db: 'x 2026-11' })).toBe('IE');
  expect(placeShort(undefined)).toBe('');
  expect(placeTitle({ country: 'IE', region: 'Leinster', city: 'Dublin', asn: 64500, networkOwner: 'Example Hosting', accuracyKm: 50, db: 'dbip-city-lite 2026-11' })).toBe(
    'Dublin, Leinster, IE · Example Hosting (AS64500) · within about 50 km · database dbip-city-lite 2026-11',
  );
  expect(placeTitle({ country: 'IE', asn: 64500, db: 'x' })).toBe('IE · AS64500 · database x');
  expect(placeTitle(null)).toBe('');
  for (const [code, words, admin] of [
    ['geoip_off', 'GeoIP is off', true],
    ['geoip_missing', 'not on this node yet', true],
    ['privacy', 'Privacy level above 0', false],
    ['budget', 'Some destinations were not placed', false],
  ] as const) {
    const w = whyNotPlaced(code);
    expect(w?.title, code).toContain(words);
    expect(w?.admin, code).toBe(admin);
    expect(w?.body.length, code).toBeGreaterThan(40);
  }
  // Live mode has its own words for the budget; the stored page's limits (1,000 addresses, a quarter of a second) do not describe a stream.
  const liveBudget = whyNotPlaced('budget', true);
  expect(liveBudget?.title).toBe('Some live rows were not placed');
  expect(liveBudget?.body).toContain('Live rows are placed at a limited rate');
  expect(liveBudget?.body).not.toContain('1,000');
  expect(liveBudget?.body).not.toContain('quarter of a second');
  expect(whyNotPlaced('budget', false)?.body).toContain('1,000 addresses');
  for (const code of ['geoip_off', 'geoip_missing', 'privacy'] as const) expect(whyNotPlaced(code, true), code).toEqual(whyNotPlaced(code, false));
  expect(whyNotPlaced(null)).toBeNull();
  expect(whyNotPlaced('nonsense')).toBeNull();
  expect(whyRowNotPlaced('budget')).toContain('200 new addresses a second');
  expect(whyRowNotPlaced('privacy')).toBe('Privacy level above 0');
  expect(whyRowNotPlaced(undefined)).toBe('');
  const w = world({
    regions: [
      { cc: 'US', name: 'US', qps: 1, count: 10, slowPct: 0, health: 'green', cities: [
        { name: 'A', lat: 10, lon: 10, weighted: 9 },
        { name: 'Off the globe', lat: 120, lon: 10, weighted: 5 },
        { name: 'B', lat: -10, lon: -10, weighted: 1 },
      ] },
    ],
  });
  const dots = cityDots(w);
  expect(dots.map((d) => d.name)).toEqual(['A', 'B']);
  expect(dots[0].r).toBe(5);
  expect(dots[1].r).toBeGreaterThanOrEqual(2);
  expect(dots[1].r).toBeLessThan(dots[0].r);
  expect(cityRows(w).map((r) => r.city.name)).toEqual(['A', 'Off the globe', 'B']);
  expect(cityRows(w, 2)).toHaveLength(2);
  expect(cityDots(world())).toEqual([]);
});

test('obs_902 the set-home-country link names the home country field', () => {
  expect(new URLSearchParams({ ...HOME_COUNTRY_LINK }).toString()).toBe('tab=queries&focus=home-country');
});
