// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-918, API-917 - the certificate of a companion against a real node, with nothing mocked: the approval
// without a DNS provider, the box on the companion's page, and what the companion itself reads.
//
// A companion calls the node's own HTTPS from another host than the node's (a node refuses its own address and
// loopback), so this file needs a second address: E2E_COMPANION_VIA=<ip>:<port>, a TCP forwarder on another host
// of the node's network that leads to port `companionNode` of this one. Without it the file is skipped.
import { spawn, type ChildProcess } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes, sign, X509Certificate, type KeyObject } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { request } from 'node:https';
import type { TLSSocket } from 'node:tls';
import { resolve } from 'node:path';
import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { E2E_ROOT, PORTS } from './ports';

const VIA = process.env.E2E_COMPANION_VIA ?? '';
const [ADDRESS, VIA_PORT] = VIA.split(':');
const NODE = `https://127.0.0.1:${PORTS.companionNode}`;
const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const ROOT = resolve(E2E_ROOT, 'companion-node');
const ID = 'films-app';
const ZONE = 'home.example.net';
const PROVIDER = 'fake-companions-e2e';

test.skip(!VIA, 'needs E2E_COMPANION_VIA, a second address of the node’s network');
test.describe.configure({ mode: 'serial' });
test.setTimeout(90_000);

let node: ChildProcess | undefined;
let ctx: BrowserContext;
let page: Page;
let csrf = '';

/** A companion, as contract section 17 says. */
const key = generateKeyPairSync('ed25519');
const publicKey = (k: KeyObject) => k.export({ format: 'jwk' }).x!;
let issuer = '';
let counter = Date.now();
const instance = randomBytes(16).toString('base64url');

const sha = (b: Buffer | string) => createHash('sha256').update(b).digest();
function framed(tag: string, parts: (Buffer | string)[]): Buffer {
  const out = [Buffer.from(tag)];
  for (const p of parts) {
    const b = Buffer.from(p);
    const n = Buffer.alloc(4);
    n.writeUInt32BE(b.length);
    out.push(n, b);
  }
  return Buffer.concat(out);
}

interface Answer {
  status: number;
  body: Record<string, any>;
  spki: Buffer;
}
function call(method: string, path: string, body = '', headers: Record<string, string> = {}): Promise<Answer> {
  return new Promise((ok, fail) => {
    const send = request(
      { host: ADDRESS, port: Number(VIA_PORT), method, path, agent: false, rejectUnauthorized: false, headers: { 'content-type': 'application/json', ...headers } },
      (res) => {
        const cert = (res.socket as TLSSocket).getPeerCertificate();
        const spki = sha(new X509Certificate(cert.raw).publicKey.export({ type: 'spki', format: 'der' }));
        let text = '';
        res.on('data', (d) => (text += d));
        res.on('end', () => ok({ status: res.statusCode!, body: text ? JSON.parse(text) : {}, spki }));
      },
    );
    send.on('error', fail);
    send.end(body);
  });
}

function signed(method: string, path: string, body = ''): Promise<Answer> {
  counter = Math.max(counter + 1, Date.now());
  const message = framed('wrendns-names-call/1', [method, path, sha(body), issuer, ID, ADDRESS, '', String(counter), instance]);
  const header = `id=${ID};address=${ADDRESS};counter=${counter};instance=${instance};sig=${sign(null, message, key.privateKey).toString('base64url')}`;
  return call(method, path, body, { 'x-wrendns-name-grant': header });
}

/** Asks for an approval and returns the code that the companion shows. */
async function ask(): Promise<string> {
  const nonceC = randomBytes(32);
  const raw = Buffer.from(publicKey(key.publicKey), 'base64url');
  const asked = await call(
    'POST',
    '/api/v1/name-grants/requests',
    JSON.stringify({
      publicKey: publicKey(key.publicKey),
      id: ID,
      label: 'films',
      displayName: 'Films',
      address: ADDRESS,
      commit: sha(Buffer.concat([Buffer.from('wrendns-names-commit/1'), nonceC])).toString('base64url'),
      certificate: { port: 443 },
    }),
  );
  expect(asked.status, JSON.stringify(asked.body)).toBeLessThan(300);
  issuer = asked.body.issuer;
  const revealed = await call('POST', `/api/v1/name-grants/requests/${asked.body.requestId}/reveal`, JSON.stringify({ nonceC: nonceC.toString('base64url') }));
  expect(revealed.status, JSON.stringify(revealed.body)).toBeLessThan(300);
  const hash = sha(framed('wrendns-names-code/1', [issuer, asked.spki, raw, ID, 'films', ADDRESS, nonceC, Buffer.from(asked.body.nonceN, 'base64url')]));
  let bits = BigInt('0x' + hash.subarray(0, 5).toString('hex'));
  let code = '';
  for (let i = 0; i < 8; i += 1) {
    code = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'[Number(bits & 31n)] + code;
    bits >>= 5n;
  }
  return code;
}

const card = () => page.getByTestId('names-card');
const row = () => card().getByTestId(`names-row-${ID}`);
const part = () => row().getByTestId('names-certificate-part');
const grantNow = async () => (await (await page.request.get(`${NODE}/api/v1/name-grants`)).json()).grants.find((g: { id: string }) => g.id === ID);
async function companions() {
  await page.goto(`${NODE}/#/settings?tab=account`);
  await page.goto(`${NODE}/#/settings?tab=companions`);
  await expect(card()).toBeVisible();
}

test.beforeAll(async ({ browser }) => {
  if (!VIA) return;
  rmSync(ROOT, { recursive: true, force: true });
  mkdirSync(resolve(ROOT, 'data'), { recursive: true });
  const cfg = resolve(ROOT, 'wrendns.toml');
  writeFileSync(
    cfg,
    `[node]
data_dir = "${resolve(ROOT, 'data')}"
name = "companion-e2e"

[[listen]]
proto = "udp"
addr = "127.0.0.1:${PORTS.companionNode}"

[[upstream]]
name = "nowhere"
url = "udp://127.0.0.1:9"

[[upstream_group]]
name = "default"
members = ["nowhere"]

[api]
listen = "0.0.0.0:${PORTS.companionNode}"
tls = { self_signed = true }
`,
  );
  const bin = process.env.WRENDNS_BIN ?? resolve(import.meta.dirname, '../../../target/debug/wrendns');
  node = spawn(bin, ['run', '-c', cfg], { stdio: 'ignore' });
  ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  page = await ctx.newPage();
  await expect(async () => {
    await page.goto(NODE);
  }).toPass({ timeout: 30_000 });
  await expect(page.getByRole('heading', { name: 'Welcome to WrenDNS' })).toBeVisible({ timeout: 30_000 });
  await page.getByLabel('Setup token').fill(readFileSync(resolve(ROOT, 'data/setup-token'), 'utf8').trim());
  await page.getByLabel('Admin username').fill(ADMIN.user);
  await page.getByLabel('Password (at least 10 characters)').fill(ADMIN.pass);
  await page.getByLabel('Repeat password').fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Create admin and sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 30_000 });
  csrf = (await (await page.request.get(`${NODE}/api/v1/auth/status`)).json()).csrfToken as string;
  const set = await page.request.put(`${NODE}/api/v1/local-settings/default`, { headers: { 'x-csrf-token': csrf }, data: { device_domain: ZONE } });
  expect(set.status(), await set.text()).toBeLessThan(300);
});

test.afterAll(async () => {
  await ctx?.close();
  node?.kill('SIGTERM');
});

test('api_918 real node: without a DNS provider the box is off, says why, and the approval gives no right', async () => {
  await companions();
  await card().getByTestId('names-open').click();
  await expect(card().getByTestId('names-window')).toBeVisible();
  const code = await ask();
  await card().getByTestId('names-code').fill(code);
  await page.keyboard.press('Enter');
  await expect(card().getByTestId('names-preview')).toContainText('Films');
  await expect(card().getByTestId('names-certificate')).toBeDisabled();
  await expect(card().getByTestId('names-certificate')).not.toBeChecked();
  await expect(card().getByTestId('names-certificate-box')).toContainText('This name will be public for ever');
  await expect(card().getByTestId('names-certificate-blocked')).toContainText(`Add a DNS provider for \`${ZONE}\` first`);
  await card().getByTestId('names-approve').click();
  await expect(card().getByTestId('names-done')).toBeVisible();
  expect((await grantNow()).certificate).toMatchObject({ allowed: false, state: 'off', offer: { blocked: 'no_provider' } });

  const records = await signed('PUT', `/api/v1/name-grants/${ID}/records`, JSON.stringify({ addresses: [ADDRESS], ttl: 60 }));
  expect(records.status, JSON.stringify(records.body)).toBe(200);
  expect(records.body.certificate).toBeUndefined();
  const refused = await signed('GET', `/api/v1/name-grants/${ID}/certificate`);
  expect([refused.status, refused.body.code]).toEqual([403, 'name_certificate_not_granted']);

  await companions();
  await expect(part().getByTestId('names-cert-state')).toHaveText('off');
  await expect(part().getByTestId('names-cert-box')).toBeDisabled();
  await expect(part().getByTestId('names-cert-blocked')).toContainText(`Add a DNS provider for \`${ZONE}\` first`);
});

test('api_918 real node: the box is turned on and off later, and a companion without a request is told so', async () => {
  const headers = { 'x-csrf-token': csrf };
  for (const [path, data] of [
    [`/api/v1/secrets/dns.${PROVIDER}`, { value: 'not-a-real-token' }],
    [`/api/v1/dns-providers/${PROVIDER}`, { kind: 'cloudflare', zone: ZONE, credential_ref: `dns.${PROVIDER}`, dry_run: false }],
  ] as const) {
    const r = await page.request.put(`${NODE}${path}`, { headers, data });
    expect(r.status(), `${path}: ${await r.text()}`).toBe(200);
  }
  await companions();
  await expect(part().getByTestId('cert-consent-provider')).toHaveValue(PROVIDER);
  await expect(part().getByTestId('names-cert-box')).toBeDisabled();
  await part().getByTestId('cert-consent-terms').check();
  await part().getByTestId('names-cert-box').click();
  await expect(part().getByTestId('names-cert-box')).toBeChecked();
  await expect(part().getByTestId('names-cert-state')).toHaveText('waits for the companion');
  await expect(part().getByTestId('names-cert-order')).toHaveCount(0);
  await expect(part().getByTestId('names-cert-revoke')).toHaveCount(0);
  expect((await grantNow()).certificate).toMatchObject({ allowed: true, state: 'request_needed' });

  const told = await signed('GET', `/api/v1/name-grants/${ID}/certificate`);
  expect(told.body).toMatchObject({ state: 'request_needed', name: `films.${ZONE}` });
  expect(told.body.askAgain).toBeUndefined();
  const records = await signed('PUT', `/api/v1/name-grants/${ID}/records`, JSON.stringify({ addresses: [ADDRESS], ttl: 60 }));
  expect(records.body.certificate).toEqual({ state: 'request_needed', name: `films.${ZONE}` });

  await part().getByTestId('names-cert-box').click();
  await part().getByTestId('names-cert-off-go').click();
  await expect(part().getByTestId('names-cert-box')).not.toBeChecked();
  await expect(part().getByTestId('names-cert-state')).toHaveText('off');
  expect((await signed('GET', `/api/v1/name-grants/${ID}/certificate`)).status).toBe(403);

  // The consent is there now, so the box alone gives the right again.
  await expect(part().getByTestId('cert-consent')).toHaveCount(0);
  await part().getByTestId('names-cert-box').click();
  await expect(part().getByTestId('names-cert-box')).toBeChecked();
  await expect(part().getByTestId('names-cert-state')).toHaveText('waits for the companion');
});
