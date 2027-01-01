// SPDX-License-Identifier: Apache-2.0
// REQ: API-906 (T31.23, ADR-1121): Conformance test runner for WrenDNS Companion Contract v1.
// Verifies AC 1 (JSON Schemas), AC 2 (ticket & assertion test vectors in exact check order),
// AC 2a (every §7.14.3 endpoint and §7.14.6 P1/P2/P4/P5/poll/cookie rule), and AC 3
// (end-to-end reference helper docs/companions/wrendns-companion.js against the live HTTPS stub).

import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { request as httpsRequest } from 'node:https';
import { request as httpRequest } from 'node:http';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { createCompanionStub } from './stub.mjs';
import { assertValid, loadSchemas, validateSchema } from './validate.mjs';
import { CompanionState, callMember, expectedByNodeFacts, rand22 } from './verifier.mjs';
import { createNodeStub } from './node-stub.mjs';
import * as helper from '../../docs/companions/wrendns-companion.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..', '..');
const SCHEMAS = loadSchemas(join(ROOT, 'docs', 'companions', 'schemas'));
const TICKET_VECTORS = JSON.parse(readFileSync(join(ROOT, 'docs', 'companions', 'vectors', 'ticket-vectors.json'), 'utf8'));
const ASSERTION_VECTORS = JSON.parse(readFileSync(join(ROOT, 'docs', 'companions', 'vectors', 'assertion-vectors.json'), 'utf8'));

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const b64u = (v) => Buffer.from(v).toString('base64url');

function makeNodeKey(label, node, status = 'current') {
  const seed = createHash('sha256').update(`conformance-test-key:${label}`).digest();
  const privateKey = createPrivateKey({ key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]), format: 'der', type: 'pkcs8' });
  const publicKey = createPublicKey(privateKey);
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const rawPub = spki.subarray(spki.length - 32);
  const kid = createHash('sha256').update(rawPub).digest().subarray(0, 16).toString('base64url');
  return {
    privateKey,
    publicKey,
    kid,
    jwk: { kty: 'OKP', crv: 'Ed25519', x: rawPub.toString('base64url'), kid, alg: 'EdDSA', use: 'sig', node, status },
  };
}

function signTicket(key, claims, headerOverrides = {}) {
  const header = { alg: 'EdDSA', typ: 'wrendns-companion-ticket+jwt', kid: key.kid, ...headerOverrides };
  const input = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(claims))}`;
  const sig = sign(null, Buffer.from(input, 'utf8'), key.privateKey);
  return `${input}.${sig.toString('base64url')}`;
}

function reqRaw(urlStr, { method = 'GET', headers = {}, body = null, ca = null } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const fn = u.protocol === 'https:' ? httpsRequest : httpRequest;
    const opts = {
      hostname: u.hostname,
      port: u.port,
      path: u.pathname + u.search,
      method,
      headers: { ...headers },
      ...(u.protocol === 'https:' ? { ca, servername: 'localhost', rejectUnauthorized: true } : {}),
    };
    const r = fn(opts, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try {
          json = JSON.parse(text);
        } catch {}
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    r.on('error', reject);
    if (body !== null) r.write(body);
    r.end();
  });
}

function extractCookies(setCookieHeader, jar = {}) {
  const arr = Array.isArray(setCookieHeader) ? setCookieHeader : setCookieHeader ? [setCookieHeader] : [];
  for (const line of arr) {
    const first = line.split(';')[0];
    const eq = first.indexOf('=');
    if (eq > 0) {
      const name = first.slice(0, eq).trim();
      const val = first.slice(eq + 1).trim();
      if (/Max-Age=0\b/i.test(line)) delete jar[name];
      else jar[name] = val;
    }
  }
  return jar;
}

const cookieHeader = (jar) =>
  Object.entries(jar)
    .map(([k, v]) => `${k}=${v}`)
    .join('; ');

let passed = 0;
const failures = [];

async function test(name, fn) {
  try {
    await fn();
    passed += 1;
  } catch (err) {
    failures.push({ name, err });
    console.error(`FAIL: ${name}\n  ${err.stack || err.message}`);
  }
}

// ============================================================================================
// AC 1 — JSON Schemas (all 11 schemas + all 15 messages + invalid rejection)
// ============================================================================================

await test('AC 1: manifest, health, revoke, self, keys, ended-sessions, pairing-bundle schemas', () => {
  assertValid(SCHEMAS.manifest, {
    schema: 'wrendns.companion.manifest/1',
    contract: 1,
    id: 'xdr',
    name: 'XDR',
    version: '1.2.3',
    publisher: 'Example Security',
    pages: [{ id: 'alerts', label: 'Alerts', path: '/alerts' }],
    section_hint: 'Monitor',
    icon_hint: 'anomalies',
    roles: { viewer: 'viewer', operator: 'analyst', admin: 'admin' },
    product: 'example-xdr',
  }, 'manifest');
  const film = {
    schema: 'wrendns.companion.manifest/1', contract: 1, id: 'films', name: 'Films', version: '1', publisher: 'P',
    pages: [{ id: 'home', label: 'Home', path: '/' }], icon_hint: 'film', open_hint: 'link',
  };
  assertValid(SCHEMAS.manifest, film, 'manifest of an app that is only a link');
  assert.ok(validateSchema(SCHEMAS.manifest, { ...film, open_hint: 'frame' }).length > 0, 'no other open_hint');
  assert.ok(validateSchema(SCHEMAS.manifest, { schema: 'wrendns.companion.manifest/1', contract: 1, id: 'BAD_ID', name: 'X', version: '1', publisher: 'P', pages: [] }).length > 0);

  assertValid(SCHEMAS.health, { status: 'ok', version: '1.0.0', time: '2026-11-29T10:00:00Z' }, 'health ok');
  assertValid(SCHEMAS.health, { status: 'degraded', reason: 'poll_failing', time: '2026-11-29T10:00:00Z' }, 'health degraded');
  assert.ok(validateSchema(SCHEMAS.health, { status: 'degraded', reason: 'INVALID REASON!' }).length > 0);

  assertValid(SCHEMAS.revoke, {}, 'revoke empty');
  assert.ok(validateSchema(SCHEMAS.revoke, { token: 'should-fail' }).length > 0);

  const key1 = makeNodeKey('schema-pi-01', 'pi-01');
  assertValid(SCHEMAS.self, {
    schema: 'wrendns.companion.self/1',
    contract: 1,
    companion_id: 'xdr',
    label: 'XDR',
    issuer: 'wrendns:reg:3q2o7Yy4c2Zq0m9T1mB1Vw',
    node: 'pi-01',
    enabled: true,
    upstream: 'https://xdr.home.example.net',
    record: 'managed',
    min_role: 'viewer',
    claims: ['name'],
    scopes: ['companion:self', 'dns:queries:read'],
    product: null,
    linked: false,
    frame_origins: ['https://pi-01.home.example.net'],
    launch_origins: ['https://pi-01.home.example.net', 'https://192.0.2.11:8053'],
    shells: [{ node: 'pi-01', frame: ['https://pi-01.home.example.net'], launch: ['https://pi-01.home.example.net', 'https://192.0.2.11:8053'] }],
    time: '2026-11-29T10:00:00Z',
  }, 'self');
  // Explicit :443 in Origin must be rejected!
  assert.ok(
    validateSchema(SCHEMAS.self, {
      schema: 'wrendns.companion.self/1', contract: 1, companion_id: 'xdr', label: 'XDR',
      issuer: 'wrendns:reg:abc', node: 'pi-01', enabled: true, upstream: 'https://xdr.home.example.net:443',
      record: 'managed', min_role: 'viewer', claims: [], scopes: ['companion:self'], product: null, linked: false,
      frame_origins: [], launch_origins: [], shells: [{ node: 'pi-01', frame: [], launch: [] }], time: '2026-11-29T10:00:00Z',
    }).length > 0,
  );

  assertValid(SCHEMAS.keys, {
    schema: 'wrendns.companion.keys/1',
    node: 'pi-01',
    keys: [key1.jwk],
    members: [{ node: 'pi-01', api: ['https://pi-01.home.example.net:8443'], tls_pins: ['webpki'] }],
    time: '2026-11-29T10:00:00Z',
  }, 'keys');

  assertValid(SCHEMAS['ended-sessions'], {
    node: 'pi-01',
    cursor: '1795860000:1',
    more: false,
    ended: [{ sid: rand22(), at: 1795860000, reason: 'role_changed' }],
  }, 'ended-sessions');

  assertValid(SCHEMAS['pairing-bundle'], {
    schema: 'wrendns.companion.pairing/1',
    contract: 1,
    companion_id: 'xdr',
    label: 'XDR',
    issuer: 'wrendns:reg:3q2o7Yy4c2Zq0m9T1mB1Vw',
    token: 'wdt_example_pairing_secret_0123',
    upstream: 'https://xdr.home.example.net',
    members: [{ node: 'pi-01', api: ['https://pi-01.home.example.net:8443'], tls_pins: ['webpki'] }],
    jwks: { keys: [key1.jwk] },
    frame_origins: ['https://pi-01.home.example.net'],
    launch_origins: ['https://pi-01.home.example.net', 'https://192.0.2.11:8053'],
    shells: [{ node: 'pi-01', frame: ['https://pi-01.home.example.net'], launch: ['https://pi-01.home.example.net', 'https://192.0.2.11:8053'] }],
    created_at: '2026-11-29T10:00:00Z',
  }, 'pairing-bundle');
});

await test('AC 1: messages.schema.json validates all 15 message types and rejects invalid ones', () => {
  const docId = rand22();
  const sid = rand22();
  const nonce = rand22();
  const all15 = [
    { wrendns: 1, type: 'hello', contract: 1, doc: 'embed', doc_id: docId, nonce },
    { wrendns: 1, type: 'hello', contract: 1, doc: 'app', doc_id: docId },
    {
      wrendns: 1, type: 'init', doc_id: docId, contract: 1, companion: 'xdr', label: 'XDR', node: 'pi-01', via: 'lan',
      route: { path: '/alerts', query: '?sev=high', fragment: '#top' }, route_from: 'load',
      theme: { scheme: 'dark', tokens: { '--brand-surface': '#0e1822' } }, locale: 'en-US',
    },
    { wrendns: 1, type: 'handoff', doc_id: docId, ticket: 'aaa.bbb.ccc', request_id: null },
    { wrendns: 1, type: 'ticket_refused', doc_id: docId, request_id: 'req1', code: 'rate_limited', retry_after: 5 },
    { wrendns: 1, type: 'handoff_failed', doc_id: docId, request_id: null, code: 'ticket_expired' },
    { wrendns: 1, type: 'navigated', doc_id: docId, path: '/alerts/4711', query: '?sev=high', fragment: '', title: 'Alert 4711' },
    { wrendns: 1, type: 'route', doc_id: docId, path: '/alerts', query: '', fragment: '', route_from: 'menu' },
    { wrendns: 1, type: 'theme', doc_id: docId, scheme: 'light', tokens: { '--brand-surface': '#f5f9fc' } },
    { wrendns: 1, type: 'reauth', doc_id: docId, nonce, request_id: 'req2' },
    { wrendns: 1, type: 'step_up', doc_id: docId, reason: 'Isolate host 192.0.2.50', nonce, request_id: 'req3', action: 'isolate_host', require_second_factor: true },
    { wrendns: 1, type: 'step_up_cancelled', doc_id: docId, request_id: 'req3' },
    { wrendns: 1, type: 'open_tab', doc_id: docId, path: '/alerts/4711', query: '', fragment: '' },
    { wrendns: 1, type: 'open_node', doc_id: docId, route: 'device', params: { id: 'dev_0123456789abcdef0123456789abcdef' } },
    { wrendns: 1, type: 'expiring', doc_id: docId, seconds: 300 },
    { wrendns: 1, type: 'signed_out', doc_id: docId, sid },
  ];
  for (const m of all15) assertValid(SCHEMAS.messages, m, `message ${m.type}`);

  // app hello MUST NOT carry a nonce; embed hello MUST carry a nonce.
  assert.ok(validateSchema(SCHEMAS.messages, { wrendns: 1, type: 'hello', contract: 1, doc: 'app', doc_id: docId, nonce }).length > 0);
  assert.ok(validateSchema(SCHEMAS.messages, { wrendns: 1, type: 'hello', contract: 1, doc: 'embed', doc_id: docId }).length > 0);
  // Unknown ticket_refused code rejected.
  assert.ok(validateSchema(SCHEMAS.messages, { wrendns: 1, type: 'ticket_refused', doc_id: docId, request_id: null, code: 'made_up' }).length > 0);
});

await test('AC 1: ticket-claims & assertion-claims schemas validate valid vectors and reject invalid claims', () => {
  for (const v of TICKET_VECTORS.vectors) {
    if (v.expect.ok) {
      const payload = JSON.parse(Buffer.from(v.ticket.split('.')[1], 'base64url').toString('utf8'));
      assertValid(SCHEMAS['ticket-claims'], payload, `ticket vector ${v.id}`);
    }
  }
  for (const v of ASSERTION_VECTORS.vectors) {
    if (v.expect.ok) {
      const payload = JSON.parse(Buffer.from(v.assertion.split('.')[1], 'base64url').toString('utf8'));
      assertValid(SCHEMAS['assertion-claims'], payload, `assertion vector ${v.id}`);
    }
  }
});

// ============================================================================================
// AC 2 — Deterministic Ticket Vectors (45 vectors, checks 1..11 in exact order over live HTTPS)
//        + Stage 2 Assertion Vectors (8 vectors)
// ============================================================================================

await test('AC 2: all 45 ticket test vectors pass/fail with exact check-order code over HTTPS POST handoff', async () => {
  assert.equal(TICKET_VECTORS.vectors.length, 45);
  for (const v of TICKET_VECTORS.vectors) {
    const state = new CompanionState({
      companionId: TICKET_VECTORS.companion_id,
      label: 'XDR',
      issuer: TICKET_VECTORS.issuer,
      members: TICKET_VECTORS.members,
      jwks: TICKET_VECTORS.jwks,
      frameOrigins: ['https://pi-01.home.example.net', 'https://pi-02.home.example.net'],
      launchOrigins: ['https://pi-01.home.example.net', 'https://192.0.2.11:8053'],
      recordedTenant: v.state.recorded_tenant ?? null,
      nowMs: () => TICKET_VECTORS.now * 1000,
    });

    for (const p of v.state.pre_sessions || []) {
      state.preSessions.set(p.nonce, {
        nonce: p.nonce,
        binding: p.binding,
        rateKey: '192.0.2.50',
        purpose: p.purpose,
        mode: p.mode || 'frame',
        return: p.return ?? null,
        route: p.route ?? null,
        action: p.action ?? null,
        reason: p.reason ?? null,
        requireSecondFactor: Boolean(p.require_second_factor),
        createdAtMs: TICKET_VECTORS.now * 1000,
        expiresAt: p.expires_at,
      });
    }
    for (const ep of v.state.expired_pre_sessions || []) {
      state.expiredPreSessions.set(ep.nonce, {
        nonce: ep.nonce,
        binding: ep.binding,
        purpose: ep.purpose,
        mode: ep.mode || 'frame',
        return: ep.return ?? null,
        route: ep.route ?? null,
        endedAt: ep.ended_at,
        rememberUntil: ep.remember_until,
      });
    }
    for (const j of v.state.seen_jtis || []) state.seenJtis.set(j.jti, j.until);
    for (const e of v.state.ended_sessions || []) {
      state.endedSessions.set(e.sid, { sid: e.sid, node: e.node, at: e.at, rememberUntil: e.remember_until });
    }
    for (const fn of v.state.failing_nodes || []) {
      state.pollState.set(fn, { cursor: null, lastSuccessSec: null, firstActiveSec: null, failing: true });
    }

    let sessionCookieVal = null;
    if (v.state.current_session) {
      sessionCookieVal = 'test-live-session-cookie';
      state.sessions.set(sessionCookieVal, {
        source: v.state.current_session.source,
        iss: v.state.current_session.iss,
        sub: v.state.current_session.sub,
        node: v.state.current_session.node,
        sid: v.state.current_session.sid,
        name: 'alice',
        role: 'admin',
        perms: [],
        amr: ['pwd', 'otp'],
        authTime: TICKET_VECTORS.now - 120,
        latestIat: TICKET_VECTORS.now - 120,
        firstCreatedAt: TICKET_VECTORS.now - 120,
        expiresAt: TICKET_VECTORS.now + 3600,
        return: null,
        stepUp: null,
      });
    }

    const stub = await createCompanionStub({ state });
    state.origin = stub.url;
    try {
      const jar = {};
      if (v.state.binding) jar['__Host-wrendns_companion_pre'] = v.state.binding;
      if (sessionCookieVal) jar['__Host-wrendns_companion_session'] = sessionCookieVal;

      const r = await reqRaw(`${stub.url}/.well-known/wrendns-companion/v1/handoff`, {
        method: 'POST',
        ca: stub.certs.caPem,
        headers: {
          'Content-Type': 'application/json',
          Origin: stub.origin,
          'Sec-Fetch-Site': 'same-origin',
          Cookie: cookieHeader(jar),
        },
        body: JSON.stringify({ ticket: v.ticket }),
      });

      if (v.expect.ok) {
        assert.equal(r.status, 200, `${v.id}: expected 200, got ${r.status} ${r.text}`);
        assertValid(SCHEMAS.endpoints.$defs.HandoffAnswer, r.json, `HandoffAnswer ${v.id}`, SCHEMAS.endpoints);
        if (v.expect.recorded_tenant !== undefined) {
          assert.equal(state.recordedTenant, v.expect.recorded_tenant, `${v.id}: recordedTenant`);
        }
        if (v.expect.effective_action !== undefined) {
          assert.equal(state.sessions.get(sessionCookieVal).stepUp.action, v.expect.effective_action, `${v.id}: effectiveAction`);
        }
      } else {
        assert.equal(r.status, v.expect.status, `${v.id}: expected status ${v.expect.status}, got ${r.status} ${r.text}`);
        assert.equal(r.json?.code, v.expect.code, `${v.id}: expected code ${v.expect.code}, got ${r.json?.code}`);
        assertValid(SCHEMAS.endpoints.$defs.Error, r.json, `Error ${v.id}`, SCHEMAS.endpoints);
        // Check 8 wrong binding MUST NOT consume the other browser's pre-session!
        if (v.id === 'fail_check8_wrong_binding') {
          const origNonce = v.state.pre_sessions[0].nonce;
          assert.ok(state.preSessions.has(origNonce), 'wrong binding must not consume another browser pre-session');
        }
      }
    } finally {
      await stub.close();
    }
  }
});

await test('AC 2: all 8 Stage 2 assertion vectors verify/fail as expected', () => {
  const state = new CompanionState({
    companionId: ASSERTION_VECTORS.companion_id,
    issuer: ASSERTION_VECTORS.issuer,
    members: ASSERTION_VECTORS.members,
    jwks: ASSERTION_VECTORS.jwks,
    nowMs: () => ASSERTION_VECTORS.now * 1000,
  });
  for (const v of ASSERTION_VECTORS.vectors) {
    const r = state.verifyStage2Assertion(v.assertion, v.request);
    assert.equal(r.ok, v.expect.ok, v.id);
    if (!v.expect.ok) assert.equal(r.code, v.expect.code, v.id);
  }
});

// ============================================================================================
// Helper factory for live AC 2a tests with controllable clock
// ============================================================================================

async function startLiveEnv({ nowSec = 1795860000, recordedTenant = null, extraOpts = {} } = {}) {
  let currentNowMs = nowSec * 1000;
  const keyPi01 = makeNodeKey('live-pi-01', 'pi-01');
  const keyPi02 = makeNodeKey('live-pi-02', 'pi-02');
  const issuer = 'wrendns:reg:3q2o7Yy4c2Zq0m9T1mB1Vw';
  const frameOrigins = ['https://pi-01.home.example.net', 'https://pi-02.home.example.net'];
  const launchOrigins = [...frameOrigins, 'https://192.0.2.11:8053'];
  const shells = [
    { node: 'pi-01', frame: ['https://pi-01.home.example.net'], launch: ['https://pi-01.home.example.net', 'https://192.0.2.11:8053'] },
    { node: 'pi-02', frame: ['https://pi-02.home.example.net'], launch: ['https://pi-02.home.example.net'] },
  ];
  const state = new CompanionState({
    companionId: 'xdr',
    label: 'XDR',
    issuer,
    members: [
      { node: 'pi-01', api: ['https://pi-01.home.example.net:8443'], tls_pins: ['webpki'] },
      { node: 'pi-02', api: ['https://pi-02.home.example.net:8443'], tls_pins: ['webpki'] },
    ],
    jwks: { keys: [keyPi01.jwk, keyPi02.jwk] },
    frameOrigins,
    launchOrigins,
    shells,
    recordedTenant,
    nowMs: () => currentNowMs,
    ...extraOpts,
  });
  const stub = await createCompanionStub({ state, plainPort: 0 });
  state.origin = stub.url;

  function mintTicket({
    key = keyPi01,
    node = key.jwk.node,
    nonce,
    purpose = 'signin',
    sid = rand22(),
    sub = 'user:usr_01',
    name = 'alice',
    role = 'operator',
    tenant = undefined,
    iat = Math.floor(currentNowMs / 1000),
    exp = iat + 60,
    session_exp = iat + 7200,
    step_up_at,
    step_up_amr,
    step_up_action,
  }) {
    const claims = {
      iss: issuer,
      aud: 'wrendns-companion:xdr',
      node,
      via: 'lan',
      kind: 'user',
      sub,
      name,
      role,
      perms: [],
      amr: ['pwd', 'otp'],
      auth_time: iat - 60,
      sid,
      session_exp,
      purpose,
      nonce,
      iat,
      exp,
      jti: rand22(),
      ...(tenant !== undefined ? { tenant } : {}),
      ...(purpose === 'step_up' ? { step_up_at: step_up_at ?? iat, step_up_amr: step_up_amr ?? ['pwd', 'otp'] } : {}),
      ...(step_up_action !== undefined ? { step_up_action } : {}),
    };
    return { ticket: signTicket(key, claims), claims };
  }

  return {
    stub,
    state,
    keyPi01,
    keyPi02,
    issuer,
    frameOrigins,
    launchOrigins,
    mintTicket,
    advanceSec(sec) {
      currentNowMs += sec * 1000;
    },
    setNowSec(sec) {
      currentNowMs = sec * 1000;
    },
    async close() {
      await stub.close();
    },
  };
}

// ============================================================================================
// AC 2a — Every single endpoint & P1/P2/P4/P5/poll/cookie clause
// ============================================================================================

await test('AC 2a: all §7.14.3 endpoints, schema compliance, 404 on non-literal encoded paths & plain HTTP', async () => {
  const env = await startLiveEnv();
  try {
    const ca = env.stub.certs.caPem;
    const base = `${env.stub.url}/.well-known/wrendns-companion/v1`;

    const man = await reqRaw(`${base}/manifest`, { ca });
    assert.equal(man.status, 200);
    assertValid(SCHEMAS.manifest, man.json, 'live manifest');

    const h = await reqRaw(`${base}/health`, { ca });
    assert.equal(h.status, 200);
    assertValid(SCHEMAS.health, h.json, 'live health');

    const rev = await reqRaw(`${base}/revoke`, { method: 'POST', ca });
    assert.equal(rev.status, 204);
    assert.equal(env.stub.revokeCalls, 1);

    const fo = await reqRaw(`${base}/frame-origins`, { ca });
    assert.equal(fo.status, 200);
    assert.equal(fo.headers['cache-control'], 'max-age=60');
    assertValid(SCHEMAS.endpoints.$defs.FrameOrigins, fo.json, 'live frame-origins', SCHEMAS.endpoints);

    const emb = await reqRaw(`${base}/embed?route=%2Falerts`, { ca });
    assert.equal(emb.status, 200);
    assert.ok(emb.headers['content-security-policy'].includes(`frame-ancestors ${env.frameOrigins.join(' ')}`));
    assert.equal(emb.headers['x-frame-options'], undefined);

    const ln = await reqRaw(`${base}/launch?return=https%3A%2F%2F192.0.2.11%3A8053&route=%2F`, { ca });
    assert.equal(ln.status, 200);
    assert.ok(ln.headers['content-security-policy'].includes("frame-ancestors 'none'"));

    // Launch MUST refuse step_up=1 (§7.14.3, AC 2a).
    const lnStep = await reqRaw(`${base}/launch?return=https%3A%2F%2F192.0.2.11%3A8053&route=%2F&step_up=1`, { ca });
    assert.equal(lnStep.status, 400);
    assert.ok(lnStep.text.includes("Start this from XDR's own page"));

    // Non-literal encoded contract paths MUST return 404 (§7.14.3).
    for (const badPath of [
      '/.well-known/wrendns-companion/v1/%68ealth',
      '/%2ewell-known/wrendns-companion/v1/manifest',
      '/.well-known/wrendns-companion/v1%2fembed',
    ]) {
      const br = await reqRaw(`${env.stub.url}${badPath}`, { ca });
      assert.equal(br.status, 404, `encoded path ${badPath} must return 404`);
    }

    // Plain HTTP listener serves manifest/health/revoke only; auth endpoints answer 404 (§7.14.1).
    assert.equal((await reqRaw(`${env.stub.plainUrl}/.well-known/wrendns-companion/v1/health`)).status, 200);
    assert.equal((await reqRaw(`${env.stub.plainUrl}/.well-known/wrendns-companion/v1/embed`)).status, 404);
    assert.equal((await reqRaw(`${env.stub.plainUrl}/.well-known/wrendns-companion/v1/session`)).status, 404);
    assert.equal((await reqRaw(`${env.stub.plainUrl}/.well-known/wrendns-companion/v1/pre-session`, { method: 'POST' })).status, 404);
  } finally {
    await env.close();
  }
});

await test('AC 2a: GET session allows absent Origin and refuses foreign Origin / foreign Sec-Fetch-Site', async () => {
  const env = await startLiveEnv();
  try {
    const ca = env.stub.certs.caPem;
    const url = `${env.stub.url}/.well-known/wrendns-companion/v1/session`;

    const absent = await reqRaw(url, { ca });
    assert.equal(absent.status, 200);
    assert.equal(absent.headers['cache-control'], 'no-store');
    assert.equal(absent.headers['access-control-allow-origin'], undefined);
    assertValid(SCHEMAS.endpoints.$defs.Session, absent.json, 'session none', SCHEMAS.endpoints);

    const same = await reqRaw(url, { ca, headers: { Origin: env.stub.origin, 'Sec-Fetch-Site': 'same-origin' } });
    assert.equal(same.status, 200);

    const foreignOrigin = await reqRaw(url, { ca, headers: { Origin: 'https://evil.example.net' } });
    assert.equal(foreignOrigin.status, 403);
    assert.equal(foreignOrigin.json.code, 'origin_refused');

    const foreignSfs = await reqRaw(url, { ca, headers: { 'Sec-Fetch-Site': 'same-site' } });
    assert.equal(foreignSfs.status, 403);
    assert.equal(foreignSfs.json.code, 'origin_refused');
  } finally {
    await env.close();
  }
});

await test('AC 2a: P1 local session protection — LocalChoice, replace_local, keep_local, nothing_pending, failed ticket preserves local session, iframe 303 redirect', async () => {
  const env = await startLiveEnv();
  try {
    const ca = env.stub.certs.caPem;
    const origin = env.stub.origin;
    const base = `${env.stub.url}/.well-known/wrendns-companion/v1`;
    const jar = {};

    // Local sign-in view ALWAYS sends frame-ancestors 'none'.
    const loginView = await reqRaw(`${env.stub.url}/login`, { ca });
    assert.ok(loginView.headers['content-security-policy'].includes("frame-ancestors 'none'"));

    // Sign in locally -> local session cookie.
    const login = await reqRaw(`${env.stub.url}/login`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'local-root' }),
    });
    assert.equal(login.status, 200);
    extractCookies(login.headers['set-cookie'], jar);

    // Frame document load (Sec-Fetch-Dest: iframe) with local session gets 303 to embed!
    const iframeLoad = await reqRaw(`${env.stub.url}/alerts?sev=high`, {
      ca, headers: { 'Sec-Fetch-Dest': 'iframe', Cookie: cookieHeader(jar) },
    });
    assert.equal(iframeLoad.status, 303);
    assert.equal(iframeLoad.headers.location, '/.well-known/wrendns-companion/v1/embed?route=%2Falerts%3Fsev%3Dhigh');

    // Embedded API call while browser holds local session gets 409 local_session!
    const embApi = await reqRaw(`${env.stub.url}/api/items`, {
      ca, headers: { 'WrenDNS-Embedded': '1', 'WrenDNS-Sid': rand22(), Cookie: cookieHeader(jar) },
    });
    assert.equal(embApi.status, 409);
    assert.equal(embApi.json.code, 'local_session');

    // Contract paths MUST ignore WrenDNS-Embedded / WrenDNS-Sid headers (§7.14.6 rule 6).
    const sessCheck = await reqRaw(`${base}/session`, {
      ca, headers: { 'WrenDNS-Embedded': '1', 'WrenDNS-Sid': rand22(), Cookie: cookieHeader(jar) },
    });
    assert.equal(sessCheck.status, 200);
    assert.equal(sessCheck.json.source, 'local');

    // Failed/late ticket MUST NOT destroy local session!
    const pre0 = await reqRaw(`${base}/pre-session`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ purpose: 'signin', mode: 'frame' }),
    });
    extractCookies(pre0.headers['set-cookie'], jar);
    const expired = env.mintTicket({ nonce: pre0.json.nonce, iat: env.state.nowSec() - 90, exp: env.state.nowSec() - 30 });
    const failH = await reqRaw(`${base}/handoff`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ ticket: expired.ticket }),
    });
    assert.equal(failH.status, 401);
    assert.equal(failH.json.code, 'ticket_expired');
    assert.equal((await reqRaw(`${base}/session`, { ca, headers: { Cookie: cookieHeader(jar) } })).json.source, 'local');

    // Valid ticket while holding local session -> 409 local_session with LocalChoice (local session still intact!).
    const pre1 = await reqRaw(`${base}/pre-session`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ purpose: 'signin', mode: 'frame' }),
    });
    const t1 = env.mintTicket({ nonce: pre1.json.nonce, name: 'alice' });
    const h1 = await reqRaw(`${base}/handoff`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ ticket: t1.ticket }),
    });
    assert.equal(h1.status, 409);
    assertValid(SCHEMAS.endpoints.$defs.LocalChoice, h1.json, 'LocalChoice 1', SCHEMAS.endpoints);
    assert.equal(h1.json.local_name, 'local-root');
    assert.equal(h1.json.wrendns_name, 'alice');
    const pending1 = h1.json.pending;

    // A second verified ticket replaces the first pending id -> old id gets 409 nothing_pending!
    const pre2 = await reqRaw(`${base}/pre-session`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ purpose: 'signin', mode: 'frame' }),
    });
    const t2 = env.mintTicket({ nonce: pre2.json.nonce, name: 'bob' });
    const h2 = await reqRaw(`${base}/handoff`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ ticket: t2.ticket }),
    });
    assert.equal(h2.status, 409);
    const pending2 = h2.json.pending;
    assert.notEqual(pending2, pending1);

    const staleConfirm = await reqRaw(`${base}/handoff`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ confirm: 'replace_local', pending: pending1 }),
    });
    assert.equal(staleConfirm.status, 409);
    assert.equal(staleConfirm.json.code, 'nothing_pending');

    // keep_local drops pending2 and answers 204 — and a second keep_local ALSO answers 204!
    const keep1 = await reqRaw(`${base}/handoff`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ confirm: 'keep_local', pending: pending2 }),
    });
    assert.equal(keep1.status, 204);
    const keep2 = await reqRaw(`${base}/handoff`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ confirm: 'keep_local', pending: pending2 }),
    });
    assert.equal(keep2.status, 204);
    // Local session still intact.
    assert.equal((await reqRaw(`${base}/session`, { ca, headers: { Cookie: cookieHeader(jar) } })).json.source, 'local');

    // Now confirm replace_local with a fresh live pending id -> atomically switches to wrendns session!
    const pre3 = await reqRaw(`${base}/pre-session`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ purpose: 'signin', mode: 'frame' }),
    });
    const t3 = env.mintTicket({ nonce: pre3.json.nonce, name: 'alice', role: 'operator' });
    const h3 = await reqRaw(`${base}/handoff`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ ticket: t3.ticket }),
    });
    const rep = await reqRaw(`${base}/handoff`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ confirm: 'replace_local', pending: h3.json.pending }),
    });
    assert.equal(rep.status, 200);
    assertValid(SCHEMAS.endpoints.$defs.HandoffAnswer, rep.json, 'replace_local answer', SCHEMAS.endpoints);
    assert.equal(rep.json.role, 'analyst'); // mapped operator -> analyst
    extractCookies(rep.headers['set-cookie'], jar);

    // Local-account-only route MUST refuse wrendns session with 403 local_account_only (rule 7).
    const localOnly = await reqRaw(`${env.stub.url}/api/local-password`, {
      method: 'POST', ca, headers: { Cookie: cookieHeader(jar) },
    });
    assert.equal(localOnly.status, 403);
    assert.equal(localOnly.json.code, 'local_account_only');

    // Embedded call with a DIFFERENT WrenDNS-Sid gets 409 session_changed (rule 6).
    const wrongSid = await reqRaw(`${env.stub.url}/api/items`, {
      ca, headers: { 'WrenDNS-Embedded': '1', 'WrenDNS-Sid': rand22(), Cookie: cookieHeader(jar) },
    });
    assert.equal(wrongSid.status, 409);
    assert.equal(wrongSid.json.code, 'session_changed');

    // Matching WrenDNS-Sid succeeds!
    const okApi = await reqRaw(`${env.stub.url}/api/items`, {
      ca, headers: { 'WrenDNS-Embedded': '1', 'WrenDNS-Sid': rep.json.sid, Cookie: cookieHeader(jar) },
    });
    assert.equal(okApi.status, 200);
  } finally {
    await env.close();
  }
});

await test('AC 2a: ended entry, disable, removal, and poll_failing invalidate confirm, ticket in flight, and pending step-up', async () => {
  // 1. ended entry -> 401 session_ended on confirm, ticket in flight, and pending step-up
  {
    const env = await startLiveEnv();
    try {
      const ca = env.stub.certs.caPem;
      const origin = env.stub.origin;
      const base = `${env.stub.url}/.well-known/wrendns-companion/v1`;

      // (a) Pending replacement confirm
      const jarA = {};
      const l = await reqRaw(`${env.stub.url}/login`, { method: 'POST', ca });
      extractCookies(l.headers['set-cookie'], jarA);
      const p1 = await reqRaw(`${base}/pre-session`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jarA) },
        body: JSON.stringify({ purpose: 'signin', mode: 'frame' }),
      });
      extractCookies(p1.headers['set-cookie'], jarA);
      const sidA = rand22();
      const tA = env.mintTicket({ nonce: p1.json.nonce, sid: sidA });
      const hA = await reqRaw(`${base}/handoff`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jarA) },
        body: JSON.stringify({ ticket: tA.ticket }),
      });
      assert.equal(hA.status, 409);

      // (b) Ticket in flight for sidA
      const jarB = {};
      const p2 = await reqRaw(`${base}/pre-session`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin },
        body: JSON.stringify({ purpose: 'signin', mode: 'frame' }),
      });
      extractCookies(p2.headers['set-cookie'], jarB);
      const tInFlight = env.mintTicket({ nonce: p2.json.nonce, sid: sidA });

      // (c) Live session + pending step-up for sidA
      const jarC = {};
      const p3 = await reqRaw(`${base}/pre-session`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin },
        body: JSON.stringify({ purpose: 'signin', mode: 'frame' }),
      });
      extractCookies(p3.headers['set-cookie'], jarC);
      const hC = await reqRaw(`${base}/handoff`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jarC) },
        body: JSON.stringify({ ticket: env.mintTicket({ nonce: p3.json.nonce, sid: sidA }).ticket }),
      });
      extractCookies(hC.headers['set-cookie'], jarC);
      const pStep = await reqRaw(`${base}/pre-session`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jarC) },
        body: JSON.stringify({ purpose: 'step_up', mode: 'frame', reason: 'Isolate', action: 'isolate_host' }),
      });
      const tStep = env.mintTicket({ nonce: pStep.json.nonce, sid: sidA, purpose: 'step_up', step_up_action: 'isolate_host' });

      // Ended-sessions poll reports sidA ended!
      env.state.recordPollSuccess('pi-01', {
        node: 'pi-01', cursor: 'c1', more: false,
        ended: [{ sid: sidA, at: env.state.nowSec(), reason: 'signed_out' }],
      });

      const confirmRes = await reqRaw(`${base}/handoff`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jarA) },
        body: JSON.stringify({ confirm: 'replace_local', pending: hA.json.pending }),
      });
      assert.equal(confirmRes.status, 401);
      assert.equal(confirmRes.json.code, 'session_ended');

      const inFlightRes = await reqRaw(`${base}/handoff`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jarB) },
        body: JSON.stringify({ ticket: tInFlight.ticket }),
      });
      assert.equal(inFlightRes.status, 401);
      assert.equal(inFlightRes.json.code, 'session_ended');

      const stepRes = await reqRaw(`${base}/handoff`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jarC) },
        body: JSON.stringify({ ticket: tStep.ticket }),
      });
      assert.equal(stepRes.status, 401);
      assert.equal(stepRes.json.code, 'session_ended');

      // A LATER ticket for the same sid with iat > at succeeds!
      env.advanceSec(5);
      const pLate = await reqRaw(`${base}/pre-session`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jarB) },
        body: JSON.stringify({ purpose: 'signin', mode: 'frame' }),
      });
      const laterRes = await reqRaw(`${base}/handoff`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jarB) },
        body: JSON.stringify({ ticket: env.mintTicket({ nonce: pLate.json.nonce, sid: sidA }).ticket }),
      });
      assert.equal(laterRes.status, 200);
    } finally {
      await env.close();
    }
  }

  // 2. Disable & Removal -> 403 not_registered + frame-ancestors 'none'
  for (const mode of ['disable', 'remove']) {
    const env = await startLiveEnv();
    try {
      const ca = env.stub.certs.caPem;
      const origin = env.stub.origin;
      const base = `${env.stub.url}/.well-known/wrendns-companion/v1`;
      const jar = {};
      const l = await reqRaw(`${env.stub.url}/login`, { method: 'POST', ca });
      extractCookies(l.headers['set-cookie'], jar);
      const p = await reqRaw(`${base}/pre-session`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
        body: JSON.stringify({ purpose: 'signin', mode: 'frame' }),
      });
      extractCookies(p.headers['set-cookie'], jar);
      const h = await reqRaw(`${base}/handoff`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
        body: JSON.stringify({ ticket: env.mintTicket({ nonce: p.json.nonce }).ticket }),
      });
      assert.equal(h.status, 409);

      if (mode === 'disable') env.state.setDisabled();
      else env.state.setRemoved();

      const c = await reqRaw(`${base}/handoff`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
        body: JSON.stringify({ confirm: 'replace_local', pending: h.json.pending }),
      });
      assert.equal(c.status, 403);
      assert.equal(c.json.code, 'not_registered');

      const emb = await reqRaw(`${base}/embed?route=%2F`, { ca });
      assert.ok(emb.headers['content-security-policy'].includes("frame-ancestors 'none'"));
    } finally {
      await env.close();
    }
  }

  // 3. 15-minute poll_failing ends sessions from pi-01 (not pi-02), drops pending, health=degraded/poll_failing, refuses tickets/confirms/step-ups with 503 poll_failing
  {
    const env = await startLiveEnv();
    try {
      const ca = env.stub.certs.caPem;
      const origin = env.stub.origin;
      const base = `${env.stub.url}/.well-known/wrendns-companion/v1`;

      // Active session from pi-01 and active session from pi-02
      const jar1 = {};
      const p1 = await reqRaw(`${base}/pre-session`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin },
        body: JSON.stringify({ purpose: 'signin', mode: 'frame' }),
      });
      extractCookies(p1.headers['set-cookie'], jar1);
      const h1 = await reqRaw(`${base}/handoff`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar1) },
        body: JSON.stringify({ ticket: env.mintTicket({ key: env.keyPi01, nonce: p1.json.nonce }).ticket }),
      });
      extractCookies(h1.headers['set-cookie'], jar1);

      const jar2 = {};
      const p2 = await reqRaw(`${base}/pre-session`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin },
        body: JSON.stringify({ purpose: 'signin', mode: 'frame' }),
      });
      extractCookies(p2.headers['set-cookie'], jar2);
      const h2 = await reqRaw(`${base}/handoff`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar2) },
        body: JSON.stringify({ ticket: env.mintTicket({ key: env.keyPi02, nonce: p2.json.nonce }).ticket }),
      });
      extractCookies(h2.headers['set-cookie'], jar2);

      // Advance 14m20s: poll pi-02 succeeds, pi-01 does NOT.
      env.advanceSec(860);
      env.state.recordPollSuccess('pi-02', { node: 'pi-02', cursor: 'c2', more: false, ended: [] });

      // At t+14m20s (ticket still within 60 s lifetime & pending still live when t+15m hits), create live pending replacement & step-up from pi-01.
      const jarLocal = {};
      extractCookies((await reqRaw(`${env.stub.url}/login`, { method: 'POST', ca })).headers['set-cookie'], jarLocal);
      const pLoc = await reqRaw(`${base}/pre-session`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jarLocal) },
        body: JSON.stringify({ purpose: 'signin', mode: 'frame' }),
      });
      extractCookies(pLoc.headers['set-cookie'], jarLocal);
      const hLoc = await reqRaw(`${base}/handoff`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jarLocal) },
        body: JSON.stringify({ ticket: env.mintTicket({ key: env.keyPi01, nonce: pLoc.json.nonce }).ticket }),
      });
      assert.equal(hLoc.status, 409);

      const pSu = await reqRaw(`${base}/pre-session`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar1) },
        body: JSON.stringify({ purpose: 'step_up', mode: 'frame', reason: 'Reset', action: 'reset_all' }),
      });
      const tSu = env.mintTicket({ key: env.keyPi01, nonce: pSu.json.nonce, sid: h1.json.sid, purpose: 'step_up', step_up_action: 'reset_all' });

      // Advance 40 s (total 15 min without pi-01 poll): pi-01 becomes poll_failing!
      env.advanceSec(40);
      const health = await reqRaw(`${base}/health`, { ca });
      assert.equal(health.status, 200);
      assert.equal(health.json.status, 'degraded');
      assert.equal(health.json.reason, 'poll_failing');
      assertValid(SCHEMAS.health, health.json, 'health poll_failing');

      // pi-01 session ended; pi-02 session STILL ALIVE!
      assert.equal((await reqRaw(`${base}/session`, { ca, headers: { Cookie: cookieHeader(jar1) } })).json.source, 'none');
      assert.equal((await reqRaw(`${base}/session`, { ca, headers: { Cookie: cookieHeader(jar2) } })).json.source, 'wrendns');

      // Pending confirm from pi-01 -> 503 poll_failing
      const confFail = await reqRaw(`${base}/handoff`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jarLocal) },
        body: JSON.stringify({ confirm: 'replace_local', pending: hLoc.json.pending }),
      });
      assert.equal(confFail.status, 503);
      assert.equal(confFail.json.code, 'poll_failing');

      // Pending step-up ticket from pi-01 -> 503 poll_failing
      const suFail = await reqRaw(`${base}/handoff`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar1) },
        body: JSON.stringify({ ticket: tSu.ticket }),
      });
      assert.equal(suFail.status, 503);
      assert.equal(suFail.json.code, 'poll_failing');

      // Fresh ticket from pi-01 -> 503 poll_failing!
      const pFresh = await reqRaw(`${base}/pre-session`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar1) },
        body: JSON.stringify({ purpose: 'signin', mode: 'frame' }),
      });
      const freshFail = await reqRaw(`${base}/handoff`, {
        method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar1) },
        body: JSON.stringify({ ticket: env.mintTicket({ key: env.keyPi01, nonce: pFresh.json.nonce }).ticket }),
      });
      assert.equal(freshFail.status, 503);
      assert.equal(freshFail.json.code, 'poll_failing');
    } finally {
      await env.close();
    }
  }
});

await test('AC 2a: tab step-up action taken from pending record, step-up without record/session/action refused, never mints session', async () => {
  const env = await startLiveEnv();
  try {
    const ca = env.stub.certs.caPem;
    const origin = env.stub.origin;
    const base = `${env.stub.url}/.well-known/wrendns-companion/v1`;
    const jar = {};

    // Step-up pre-session without live wrendns session -> 403 no_session.
    const noSess = await reqRaw(`${base}/pre-session`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin },
      body: JSON.stringify({ purpose: 'step_up', mode: 'tab', return: 'https://192.0.2.11:8053', route: '/alerts', action: 'isolate_host', reason: 'Isolate' }),
    });
    assert.equal(noSess.status, 403);
    assert.equal(noSess.json.code, 'no_session');

    // Sign in first.
    const pSign = await reqRaw(`${base}/pre-session`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin },
      body: JSON.stringify({ purpose: 'signin', mode: 'tab', return: 'https://192.0.2.11:8053', route: '/alerts' }),
    });
    extractCookies(pSign.headers['set-cookie'], jar);
    const sid = rand22();
    const hSign = await reqRaw(`${base}/handoff`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ ticket: env.mintTicket({ nonce: pSign.json.nonce, sid }).ticket }),
    });
    assert.equal(hSign.status, 200);
    extractCookies(hSign.headers['set-cookie'], jar);

    // Tab step-up pre-session with action='isolate_host'.
    const pTabSu = await reqRaw(`${base}/pre-session`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ purpose: 'step_up', mode: 'tab', return: 'https://192.0.2.11:8053', route: '/alerts/4711', action: 'isolate_host', reason: 'Isolate host' }),
    });
    assert.equal(pTabSu.status, 200);
    assert.equal(pTabSu.json.expires_in, 600);

    // Tab step-up ticket carries NO step_up_action claim; action is taken from pending step-up record!
    const tTabSu = env.mintTicket({ nonce: pTabSu.json.nonce, sid, purpose: 'step_up', step_up_amr: ['pwd', 'otp'] });
    const hTabSu = await reqRaw(`${base}/handoff`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ ticket: tTabSu.ticket }),
    });
    assert.equal(hTabSu.status, 200);
    assert.equal(hTabSu.json.route, '/alerts/4711');

    // Destructive API accepts matching action ONCE, refuses second use!
    const act1 = await reqRaw(`${env.stub.url}/api/destructive`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Cookie: cookieHeader(jar) },
      body: JSON.stringify({ action: 'isolate_host', require_second_factor: true }),
    });
    assert.equal(act1.status, 200);
    const act2 = await reqRaw(`${env.stub.url}/api/destructive`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Cookie: cookieHeader(jar) },
      body: JSON.stringify({ action: 'isolate_host', require_second_factor: true }),
    });
    assert.equal(act2.status, 403);

    // Step-up ticket with wrong step_up_action -> 403 ticket_subject.
    const pSuWrong = await reqRaw(`${base}/pre-session`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ purpose: 'step_up', mode: 'frame', action: 'isolate_host', reason: 'Isolate' }),
    });
    const hSuWrong = await reqRaw(`${base}/handoff`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ ticket: env.mintTicket({ nonce: pSuWrong.json.nonce, sid, purpose: 'step_up', step_up_action: 'delete_all' }).ticket }),
    });
    assert.equal(hSuWrong.status, 403);
    assert.equal(hSuWrong.json.code, 'ticket_subject');

    // Step-up ticket without a pending step-up record -> 401 ticket_nonce.
    const hNoRec = await reqRaw(`${base}/handoff`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ ticket: env.mintTicket({ nonce: rand22(), sid, purpose: 'step_up' }).ticket }),
    });
    assert.equal(hNoRec.status, 401);
    assert.equal(hNoRec.json.code, 'ticket_nonce');
  } finally {
    await env.close();
  }
});

await test('AC 2a: 30-minute binding cookie, late tab ticket presession_expired with route & return, unprefixed cookie ignored on HTTPS, P4 tenant rule', async () => {
  const env = await startLiveEnv();
  try {
    const ca = env.stub.certs.caPem;
    const origin = env.stub.origin;
    const base = `${env.stub.url}/.well-known/wrendns-companion/v1`;
    const jar = {};

    const pre = await reqRaw(`${base}/pre-session`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin },
      body: JSON.stringify({ purpose: 'signin', mode: 'tab', return: 'https://192.0.2.11:8053', route: '/alerts/4711?sev=high' }),
    });
    assert.equal(pre.status, 200);
    assert.equal(pre.json.expires_in, 600);
    const setPre = Array.isArray(pre.headers['set-cookie']) ? pre.headers['set-cookie'][0] : pre.headers['set-cookie'];
    assert.ok(setPre.startsWith('__Host-wrendns_companion_pre='));
    assert.ok(setPre.includes('Max-Age=1800'));
    assert.ok(setPre.includes('Secure'));
    assert.ok(setPre.includes('HttpOnly'));
    assert.ok(setPre.includes('SameSite=Strict'));
    assert.ok(setPre.includes('Path=/'));
    extractCookies(pre.headers['set-cookie'], jar);

    // Advance 610 s (past 600 s tab pre-session, within 10-min remembered window & 30-min cookie).
    env.advanceSec(610);
    const lateTicket = env.mintTicket({ nonce: pre.json.nonce });
    const lateRes = await reqRaw(`${base}/handoff`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ ticket: lateTicket.ticket }),
    });
    assert.equal(lateRes.status, 401);
    assert.equal(lateRes.json.code, 'presession_expired');
    assert.equal(lateRes.json.route, '/alerts/4711?sev=high');
    assert.equal(lateRes.json.return, 'https://192.0.2.11:8053');

    // Binding cookie is refreshed on handoff too!
    const refreshed = Array.isArray(lateRes.headers['set-cookie']) ? lateRes.headers['set-cookie'][0] : lateRes.headers['set-cookie'];
    assert.ok(refreshed.includes('__Host-wrendns_companion_pre=') && refreshed.includes('Max-Age=1800'));

    // Unprefixed cookie on HTTPS is IGNORED — never authenticates and never causes refusal alongside __Host-!
    const unprefixedOnly = await reqRaw(`${base}/session`, {
      ca, headers: { Cookie: 'wrendns_companion_session=planted-by-sibling' },
    });
    assert.equal(unprefixedOnly.status, 200);
    assert.equal(unprefixedOnly.json.source, 'none');

    // Sign in linked (P4 records tenant ten_example_01)
    const pLink = await reqRaw(`${base}/pre-session`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ purpose: 'signin', mode: 'frame' }),
    });
    const hLink = await reqRaw(`${base}/handoff`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ ticket: env.mintTicket({ nonce: pLink.json.nonce, tenant: 'ten_example_01' }).ticket }),
    });
    assert.equal(hLink.status, 200);
    assert.equal(env.state.recordedTenant, 'ten_example_01');
    extractCookies(hLink.headers['set-cookie'], jar);

    // Real __Host- session + planted unprefixed cookie -> STILL succeeds (200, never refused)!
    const bothCookies = await reqRaw(`${env.stub.url}/api/items`, {
      ca, headers: { Cookie: `wrendns_companion_session=planted; ${cookieHeader(jar)}` },
    });
    assert.equal(bothCookies.status, 200);

    // P4: ticket without tenant after linked -> 403 ticket_tenant; different tenant -> 403 ticket_tenant.
    const pUnlink = await reqRaw(`${base}/pre-session`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ purpose: 'signin', mode: 'frame' }),
    });
    const hUnlink = await reqRaw(`${base}/handoff`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ ticket: env.mintTicket({ nonce: pUnlink.json.nonce }).ticket }),
    });
    assert.equal(hUnlink.status, 403);
    assert.equal(hUnlink.json.code, 'ticket_tenant');

    // Admin accepts tenant change -> new tenant succeeds!
    env.state.acceptTenantChange('ten_example_02');
    const pNew = await reqRaw(`${base}/pre-session`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ purpose: 'signin', mode: 'frame' }),
    });
    const hNew = await reqRaw(`${base}/handoff`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ ticket: env.mintTicket({ nonce: pNew.json.nonce, tenant: 'ten_example_02' }).ticket }),
    });
    assert.equal(hNew.status, 200);
  } finally {
    await env.close();
  }
});

await test('AC 2a: POST callback Origin/JWS checks, pre-session 8/binding & 60/min IPv6 /64 limits, §7.14.5 key & Self majority merging', async () => {
  const env = await startLiveEnv();
  try {
    const ca = env.stub.certs.caPem;
    const base = `${env.stub.url}/.well-known/wrendns-companion/v1`;

    // POST callback Origin & ticket validation
    const cbBadOrigin = await reqRaw(`${base}/callback`, {
      method: 'POST', ca,
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Origin: 'https://evil.example.net' },
      body: 'ticket=aaa.bbb.ccc',
    });
    assert.equal(cbBadOrigin.status, 403);
    assert.ok(cbBadOrigin.text.includes('origin_refused'));

    const cbBadTicket = await reqRaw(`${base}/callback`, {
      method: 'POST', ca,
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Origin: 'https://192.0.2.11:8053' },
      body: 'ticket=' + encodeURIComponent('<script>alert(1)</script>'),
    });
    assert.equal(cbBadTicket.status, 400);
    assert.ok(!cbBadTicket.text.includes('<script>alert(1)</script>'));

    const cbOk = await reqRaw(`${base}/callback`, {
      method: 'POST', ca,
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Origin: 'https://192.0.2.11:8053' },
      body: 'ticket=aaa.bbb.ccc',
    });
    assert.equal(cbOk.status, 200);
    assert.equal(cbOk.headers['cache-control'], 'no-store');
    assert.equal(cbOk.headers['referrer-policy'], 'no-referrer');
    assert.ok(cbOk.headers['content-security-policy'].includes("frame-ancestors 'none'"));
    assert.ok(cbOk.headers['content-security-policy'].includes("script-src 'self'"));
    assert.ok(cbOk.text.includes('data-ticket="aaa.bbb.ccc"'));

    // 8-per-binding eviction -> 9th pushes 1st into remembered expiredPreSessions!
    const jar = {};
    const nonces = [];
    for (let i = 0; i < 9; i++) {
      const r = await reqRaw(`${base}/pre-session`, {
        method: 'POST', ca,
        headers: { 'Content-Type': 'application/json', Origin: env.stub.origin, 'X-Test-Client-IP': '192.0.2.77', Cookie: cookieHeader(jar) },
        body: JSON.stringify({ purpose: 'signin', mode: 'frame' }),
      });
      assert.equal(r.status, 200);
      extractCookies(r.headers['set-cookie'], jar);
      nonces.push(r.json.nonce);
    }
    assert.ok(!env.state.preSessions.has(nonces[0]), 'oldest pre-session evicted');
    assert.ok(env.state.expiredPreSessions.has(nonces[0]), 'evicted pre-session remembered as ended');

    // 60/min per IPv6 /64 (different host suffixes under 2001:db8:1:2::/64 share one bucket!)
    for (let i = 0; i < 60; i++) {
      const r = await reqRaw(`${base}/pre-session`, {
        method: 'POST', ca,
        headers: { 'Content-Type': 'application/json', Origin: env.stub.origin, 'X-Test-Client-IP': `2001:db8:1:2::${(i + 1).toString(16)}` },
        body: JSON.stringify({ purpose: 'signin', mode: 'frame' }),
      });
      assert.equal(r.status, 200);
    }
    const over = await reqRaw(`${base}/pre-session`, {
      method: 'POST', ca,
      headers: { 'Content-Type': 'application/json', Origin: env.stub.origin, 'X-Test-Client-IP': '2001:db8:1:2::ffff' },
      body: JSON.stringify({ purpose: 'signin', mode: 'frame' }),
    });
    assert.equal(over.status, 429);
    assert.equal(over.json.code, 'rate_limited');
    assert.ok(Number(over.headers['retry-after']) >= 1);

    // §7.14.5 Key merging: rogue pi-02 CANNOT inject a key claiming to belong to pi-01!
    const rogueKey = makeNodeKey('rogue-for-pi01', 'pi-01');
    const pi03Key = makeNodeKey('live-pi-03', 'pi-03');
    const m3 = [
      { node: 'pi-01', api: ['https://pi-01.home.example.net:8443'], tls_pins: ['webpki'] },
      { node: 'pi-02', api: ['https://pi-02.home.example.net:8443'], tls_pins: ['webpki'] },
      { node: 'pi-03', api: ['https://pi-03.home.example.net:8443'], tls_pins: ['webpki'] },
    ];
    env.state.mergeNodeAnswers([
      {
        fromNode: 'pi-01',
        keysAnswer: { schema: 'wrendns.companion.keys/1', node: 'pi-01', keys: [env.keyPi01.jwk], members: m3 },
        selfAnswer: { frame_origins: ['https://pi-01.home.example.net', 'https://pi-03.home.example.net'] },
      },
      {
        fromNode: 'pi-02',
        keysAnswer: { schema: 'wrendns.companion.keys/1', node: 'pi-02', keys: [env.keyPi02.jwk, rogueKey.jwk], members: m3 },
        selfAnswer: { frame_origins: ['https://evil.example.net'] }, // minority!
      },
    ]);
    assert.equal(env.state.members.size, 3, 'majority of 2 accepted 3-member list');
    assert.equal(env.state._findKey(rogueKey.kid), null, 'pi-02 cannot inject a key for pi-01');
    assert.ok(!env.state.frameOrigins.includes('https://evil.example.net'), 'minority Self change ignored');

    // Now remove pi-02 by majority of 3 (pi-01 and pi-03 agree).
    const m2 = [m3[0], m3[2]];
    const remRes = env.state.mergeNodeAnswers([
      { fromNode: 'pi-01', keysAnswer: { schema: 'wrendns.companion.keys/1', node: 'pi-01', keys: [env.keyPi01.jwk], members: m2 } },
      { fromNode: 'pi-03', keysAnswer: { schema: 'wrendns.companion.keys/1', node: 'pi-03', keys: [pi03Key.jwk], members: m2 } },
    ]);
    assert.equal(remRes.action, 'pull_rotated_token');
    assert.ok(!env.state.members.has('pi-02'));
    assert.equal(env.state._findKey(env.keyPi02.kid), null, 'removed member keys dropped immediately');
  } finally {
    await env.close();
  }
});

// ============================================================================================
// Section 6.1 and 6.2: which member answered, and a refused token judged by all members
// ============================================================================================

const M3 = ['pi-01', 'pi-02', 'pi-03'].map((node) => ({
  node,
  api: [`https://${node}.home.example.net`, 'https://dns.home.example.net'],
  tls_pins: ['webpki'],
}));

function threeMembers() {
  let nowMs = 1_800_000_000_000;
  const state = new CompanionState({
    companionId: 'xdr', label: 'XDR', issuer: 'wrendns:reg:x', origin: 'https://xdr.home.example.net',
    members: M3, nowMs: () => nowMs,
  });
  return { state, later: (sec) => { nowMs += sec * 1000; } };
}

const word = (fromNode, code) => (code === 'down'
  ? { fromNode, status: null }
  : { fromNode, status: code ? 401 : 200, errorCode: code });
const words = (...codes) => codes.map((c, i) => word(M3[i].node, c));

await test('Section 6.2: a refused token is judged by all members; a tie counts as refused; an unreachable member as neither', async () => {
  const INVALID = 'token_invalid';
  for (const [codes, action, health] of [
    [[null, null, null], 'ok', undefined],
    [[INVALID, null, null], 'ok', 'token_refused'],
    [[INVALID, INVALID, null], 'pairing_needed', 'pairing_needed'],
    [[INVALID, null, 'down'], 'pairing_needed', 'pairing_needed'],
    [[INVALID, 'down', 'down'], 'pairing_needed', 'pairing_needed'],
    [['down', 'down', 'down'], 'ok', undefined],
    [[INVALID, 'companion_disabled', null], 'ok', 'token_refused'],
  ]) {
    const { state } = threeMembers();
    assert.equal(state.mergeNodeAnswers(words(...codes)).action, action, String(codes));
    assert.equal(state.health().reason, health, String(codes));
    assertValid(SCHEMAS.health, state.health(), 'health');
    assert.equal(state.health().status, health ? 'degraded' : 'ok');
  }
});

await test('Section 6.2: the refusing member takes no new sign-ins at once, its sessions go on until the poll rule ends them', async () => {
  const { state, later } = threeMembers();
  const session = (node) => ({ source: 'wrendns', node, sid: rand22(), latestIat: state.nowSec(), expiresAt: state.nowSec() + 7200 });
  state.sessions.set('a', session('pi-01'));
  state.sessions.set('b', session('pi-02'));
  state.evaluatePollHealth();
  state.mergeNodeAnswers(words('token_invalid', null, null));
  assert.equal(state._check11('x', 'pi-01', state.nowSec()).code, 'poll_failing');
  assert.equal(state._check11('x', 'pi-02', state.nowSec()), null);
  assert.ok(state.getSessionByCookie('a'), 'a running session goes on');
  later(14 * 60);
  state.recordPollSuccess('pi-02', {});
  state.evaluatePollHealth();
  assert.ok(state.getSessionByCookie('a'));
  later(60);
  state.evaluatePollHealth();
  assert.equal(state.getSessionByCookie('a'), null, 'ended after 15 minutes');
  assert.ok(state.getSessionByCookie('b'));
  // The member accepts the token again.
  state.recordPollSuccess('pi-01', {});
  state.mergeNodeAnswers(words(null, null, null));
  assert.equal(state._check11('x', 'pi-01', state.nowSec()), null);
  assert.equal(state.health().status, 'ok');
});

await test('Section 6.2: at most 10 minutes of patience, only after a pulled token, never for removed or disabled', async () => {
  const all = (code) => words(code, code, code);
  const { state, later } = threeMembers();
  state.adoptPulledToken('wdt_pulled');
  assert.equal(state.mergeNodeAnswers(all('token_invalid')).action, 'ok');
  assert.equal(state.health().reason, 'token_refused', 'degraded from the first refusal');
  later(599);
  assert.equal(state.mergeNodeAnswers(all('token_invalid')).action, 'ok');
  later(1);
  assert.equal(state.mergeNodeAnswers(all('token_invalid')).action, 'pairing_needed');

  const removed = threeMembers().state;
  removed.adoptPulledToken('wdt_pulled');
  assert.equal(removed.mergeNodeAnswers(all('companion_removed')).action, 'removed');

  const off = threeMembers().state;
  off.adoptPulledToken('wdt_pulled');
  const self = (node) => ({ fromNode: node, selfAnswer: { enabled: false } });
  off.mergeNodeAnswers(M3.map((m) => self(m.node)));
  assert.equal(off.enabled, false, 'disabled at once');
});

await test('Section 6.2: what counts as accepting: the closed list, and only an answer that is certainly the member\'s own', () => {
  const w = CompanionState.tokenWord;
  for (const [answer, word] of [
    [{ status: 200 }, 'accepts'],
    [{ status: 403, errorCode: 'companion_token_refused' }, 'accepts'],
    [{ status: 401, errorCode: 'companion_disabled' }, 'accepts'],
    [{ status: 200, sharedOrigin: true }, null],
    [{ status: 401, errorCode: 'companion_disabled', sharedOrigin: true }, null],
    [{ status: 200, sharedOrigin: true, named: true }, 'accepts'],
    [{ status: 403, errorCode: 'forbidden' }, null],
    [{ status: 404 }, null],
    [{ status: 429 }, null],
    [{ status: 401, errorCode: 'token_rotated' }, null],
    [{ status: 503 }, null],
    [{ status: null }, null],
    [{ status: 401, errorCode: 'token_invalid', sharedOrigin: true }, 'refused_by_some'],
  ]) {
    assert.equal(w(answer), word, JSON.stringify(answer));
  }
});

await test('Section 6.2: a last word outlives one missed round, and ends with the second in a row', () => {
  const { state, later } = threeMembers();
  const INVALID = 'token_invalid';
  assert.equal(state.mergeNodeAnswers(words(INVALID, null, null)).action, 'ok');
  later(60);
  assert.equal(state.mergeNodeAnswers(words(INVALID, null, 'down')).action, 'ok', 'one slow round');
  assert.equal(state.mergeNodeAnswers(words(INVALID, null, 'down')).action, 'ok', 'the same minute');
  assert.equal(state._check11('x', 'pi-01', state.nowSec()).code, 'poll_failing');
  later(60);
  assert.equal(state.mergeNodeAnswers(words(INVALID, null, null)).action, 'ok');
  later(60);
  assert.equal(state.mergeNodeAnswers(words(INVALID, null, 'down')).action, 'ok', 'not in a row');
  later(60);
  assert.equal(state.mergeNodeAnswers(words(INVALID, null, 'down')).action, 'pairing_needed');
});

await test('Section 6.2: members that cannot check the token (503) refuse nothing: no pairing_needed, however long it takes', () => {
  const { state, later } = threeMembers();
  const cannotTell = M3.map((m) => ({ fromNode: m.node, status: 503, errorCode: 'unavailable' }));
  for (let minute = 0; minute < 30; minute++) {
    assert.equal(state.mergeNodeAnswers(cannotTell).action, 'ok', `minute ${minute}`);
    assert.equal(state.judgeToken(), 'fine');
    later(60);
  }
});

await test('Section 6.2: only an accepting answer ends a refusal: a silent member that refused takes no sign-ins, and counts as neither', () => {
  const { state, later } = threeMembers();
  const check = () => state._check11('x', 'pi-01', state.nowSec())?.code;
  state.mergeNodeAnswers(words('token_invalid', null, null));
  for (let minute = 1; minute <= 16; minute++) {
    later(60);
    assert.equal(state.mergeNodeAnswers(words('down', null, null)).action, 'ok');
    assert.equal(check(), 'poll_failing', `minute ${minute}`);
  }
  assert.equal(state.judgeToken(), 'fine', 'it counts as neither');
  assert.equal(state.health().reason, 'token_refused');
  later(60);
  state.mergeNodeAnswers(words(null, null, null));
  assert.equal(check(), undefined);
  assert.equal(state.health().status, 'ok');
});

await test('Section 6.2: a refusal over a shared origin blocks the member called only until two silent rounds have passed', async () => {
  // Every member is listed with the one shared name, which leads to pi-02. It refuses once, then accepts.
  const only = M3.map((m) => ({ ...m, api: ['https://dns.home.example.net'] }));
  let refusals = 1;
  const at = async () => (refusals-- > 0
    ? { status: 401, json: { code: 'token_invalid' } }
    : { status: 200, json: { node: 'pi-02' } });
  const { state, later } = threeMembers();
  const blocked = () => M3.filter((m) => state._check11('x', m.node, state.nowSec())).map((m) => m.node);
  const round = async () => {
    const answers = [];
    for (const m of only) answers.push(await callMember(m, only, at));
    return state.mergeNodeAnswers(answers).action;
  };
  assert.equal(await round(), 'ok');
  assert.deepEqual(blocked(), ['pi-01']);
  assert.equal(state.health().reason, 'token_refused');
  for (const left of [['pi-01'], []]) {
    later(60);
    assert.equal(await round(), 'ok');
    assert.deepEqual(blocked(), left);
  }
  assert.equal(state.health().status, 'ok');
});

await test('Section 6.2: in pairing_needed the same token is tried again after 5 to 15 minutes, and a strict majority ends the state', () => {
  const INVALID = 'token_invalid';
  const named = (...codes) => words(...codes).map((a) => ({ ...a, named: a.status === 200 }));
  const { state, later } = threeMembers();
  state.mergeNodeAnswers(words(INVALID, INVALID, null));
  assert.equal(state.recheckDue(), false);
  later(299);
  assert.equal(state.recheckDue(), false);
  assert.equal(state.recheckToken(named(null, null, null)), false, 'not due');
  later(601);
  assert.equal(state.recheckDue(), true);
  assert.equal(state.recheckToken(named(INVALID, INVALID, null)), false, 'one of three');
  assert.equal(state.recheckDue(), false, 'waits again');
  later(900);
  assert.equal(state.recheckToken(words(null, null, null)), false, 'nobody is named');
  later(900);
  assert.equal(state.recheckToken(named(INVALID, null, null)), true);
  assert.equal(state.health().reason, 'token_refused');
  assert.equal(state._check11('x', 'pi-01', state.nowSec()).code, 'poll_failing');
  assert.equal(state._check11('x', 'pi-02', state.nowSec()), null);

  // Rotated in the meantime: the usual single pull, for a strict majority at origins of their own.
  const ROTATED = 'token_rotated';
  const turned = threeMembers();
  turned.state.mergeNodeAnswers(words(INVALID, INVALID, INVALID));
  turned.later(900);
  assert.equal(turned.state.recheckToken(words(ROTATED, INVALID, INVALID)), false, 'one of three');
  turned.later(900);
  const shared = words(ROTATED, ROTATED, INVALID).map((a) => ({ ...a, sharedOrigin: true }));
  assert.equal(turned.state.recheckToken(shared), false, 'nobody knows whose answers');
  turned.later(900);
  assert.equal(turned.state.recheckToken(words(ROTATED, ROTATED, INVALID)), 'pull_rotated_token');
  assert.equal(turned.state.health().reason, 'pairing_needed', 'until the token is there');
  turned.state.adoptPulledToken('wdt_new');
  assert.equal(turned.state.health().status, 'ok');

  // Never after the companion was removed, nor after somebody else pulled its token.
  const gone = threeMembers();
  gone.state.mergeNodeAnswers(words(INVALID, INVALID, INVALID));
  gone.later(900);
  gone.state.recheckToken(words('companion_removed', 'companion_removed', null));
  const pulled = threeMembers();
  pulled.state.needPairing({ final: true });
  for (const { state: s, later: wait } of [gone, pulled]) {
    wait(86_400);
    assert.equal(s.recheckDue(), false);
    assert.equal(s.recheckToken(named(null, null, null)), false);
    assert.equal(s.health().reason, 'pairing_needed');
  }
});

await test('Section 6.1: the companion checks which member answered and tries the next origin', async () => {
  // The shared name leads to pi-02, whichever member is called.
  const at = (refusing) => async (origin) => {
    const host = new URL(origin).hostname;
    if (host.startsWith('pi-03')) throw new Error('unreachable');
    const node = host.startsWith('dns') ? 'pi-02' : host.split('.')[0];
    return refusing.includes(node)
      ? { status: 401, json: { code: 'token_invalid' } }
      : { status: 200, json: { node, cursor: '1', more: false, ended: [] } };
  };
  const shuffled = M3.map((m) => ({ ...m, api: [...m.api].reverse() }));
  for (const members of [M3, shuffled]) {
    const ask = (refusing) => Promise.all(members.map((m) => callMember(m, members, at(refusing))));
    const good = await ask([]);
    assert.deepEqual(good.map((a) => a.status), [200, 200, null], 'pi-03 gave no answer of its own');
    assert.equal(good[0].json.node, 'pi-01');
    // pi-02 refuses: over the shared name nobody else is blamed for it.
    const { state } = threeMembers();
    const bad = await ask(['pi-02']);
    assert.deepEqual(bad.map((a) => a.status === 401 && Boolean(a.sharedOrigin)), [false, false, true]);
    assert.equal(bad[0].status, 200);
    state.mergeNodeAnswers(bad.map(({ json, ...a }) => a));
    assert.equal(state.tokenWords.get('pi-01'), 'accepts');
    assert.equal(state.tokenWords.get('pi-03'), 'refused_by_some');
  }
  // Only the shared name works, and it refuses: with no member accepting, that is enough.
  const { state } = threeMembers();
  const only = await Promise.all(M3.map((m) => callMember(m, M3, async (o) => {
    if (!o.includes('//dns.')) throw new Error('unreachable');
    return { status: 401, json: { code: 'token_invalid' } };
  })));
  assert.equal(state.mergeNodeAnswers(only).action, 'pairing_needed');
});

// ============================================================================================
// AC 3 — End-to-end verification of docs/companions/wrendns-companion.js against live HTTPS stub
// ============================================================================================

function installBrowserShim({ origin, pathname = '/.well-known/wrendns-companion/v1/embed', search = '?route=%2Falerts%3Fq%3D1', hash = '', embedded = true, ca, jar = {} }) {
  const listeners = new Map();
  const postedToParent = [];
  const replacedLocations = [];
  let reloaded = 0;
  const styles = new Map();
  const ss = new Map();

  const parentWin = {
    postMessage(msg, targetOrigin) {
      postedToParent.push({ msg, targetOrigin });
    },
  };
  const win = {
    parent: embedded ? parentWin : null,
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      listeners.get(type)?.delete(fn);
    },
    dispatchMessage(originFrom, data, source = parentWin) {
      const ev = { origin: originFrom, data, source };
      for (const fn of [...(listeners.get('message') || [])]) fn(ev);
    },
  };
  if (!embedded) win.parent = win;

  const loc = {
    origin,
    pathname,
    search,
    hash,
    replace(url) { replacedLocations.push(url); },
    reload() { reloaded += 1; },
  };
  const doc = {
    title: 'Alerts Console',
    documentElement: {
      dataset: {},
      style: { setProperty: (k, v) => styles.set(k, v) },
    },
    body: { dataset: {} },
  };
  const storage = {
    getItem: (k) => (ss.has(k) ? ss.get(k) : null),
    setItem: (k, v) => ss.set(k, String(v)),
  };

  const fetchImpl = async (input, init = {}) => {
    const u = new URL(typeof input === 'string' ? input : input.url, origin);
    const hdrs = {};
    if (init.headers) {
      const hObj = init.headers instanceof Headers ? init.headers : new Headers(init.headers);
      for (const [k, v] of hObj.entries()) hdrs[k] = v;
    }
    const method = init.method || 'GET';
    if (method !== 'GET') hdrs.Origin = origin;
    hdrs['Sec-Fetch-Site'] = 'same-origin';
    const cStr = cookieHeader(jar);
    if (cStr) hdrs.Cookie = cStr;

    const r = await reqRaw(u.toString(), { method, headers: hdrs, body: init.body ?? null, ca });
    extractCookies(r.headers['set-cookie'], jar);
    const makeRes = () => ({
      ok: r.status >= 200 && r.status < 300,
      status: r.status,
      headers: new Headers(Object.entries(r.headers).flatMap(([k, v]) => (Array.isArray(v) ? v.map((x) => [k, x]) : [[k, String(v)]]))),
      text: async () => r.text,
      json: async () => JSON.parse(r.text),
      clone: () => makeRes(),
    });
    return makeRes();
  };

  globalThis.window = win;
  globalThis.location = loc;
  globalThis.document = doc;
  globalThis.sessionStorage = storage;
  globalThis.fetch = fetchImpl;

  return {
    win,
    parentWin,
    postedToParent,
    replacedLocations,
    styles,
    ss,
    jar,
    get reloaded() { return reloaded; },
    cleanup() {
      delete globalThis.window;
      delete globalThis.location;
      delete globalThis.document;
      delete globalThis.sessionStorage;
      delete globalThis.fetch;
    },
  };
}

await test('AC 3: wrendns-companion.js full lifecycle (embed handoff, app connect, theme, 401 reauth, step-up, 409 local_session -> embed, signed_out -> end)', async () => {
  const env = await startLiveEnv();
  const ca = env.stub.certs.caPem;
  const jar = {};

  // 1. checkRoute security checks
  const shim0 = installBrowserShim({ origin: env.stub.origin, ca, jar });
  try {
    assert.deepEqual(helper.checkRoute('/alerts?q=a%2Fb#top'), { route: '/alerts?q=a%2Fb#top', valid: true });
    assert.equal(helper.checkRoute('//evil.example.net/x').valid, false);
    assert.equal(helper.checkRoute('javascript:alert(1)').valid, false);
    assert.equal(helper.checkRoute('/%2ewell-known/wrendns-companion/v1/embed').valid, false);
    assert.equal(helper.checkRoute('/a\\b').valid, false);
  } finally {
    shim0.cleanup();
  }

  // 2. startEmbed: frame-origins -> pre-session -> hello (exact frame_origins, never "*") -> init -> handoff -> POST handoff -> location.replace
  const shim1 = installBrowserShim({ origin: env.stub.origin, ca, jar });
  const sid1 = rand22();
  try {
    assert.equal(helper.isEmbedded(), true);
    const emb = await helper.startEmbed({ onError: (e) => { throw new Error(`unexpected embed error: ${JSON.stringify(e)}`); } });
    // hello was posted to BOTH frame_origins and NEVER "*"
    assert.equal(shim1.postedToParent.length, 2);
    assert.deepEqual(shim1.postedToParent.map((p) => p.targetOrigin), env.frameOrigins);
    const helloMsg = shim1.postedToParent[0].msg;
    assertValid(SCHEMAS.messages, helloMsg, 'helper embed hello');
    assert.equal(helloMsg.doc, 'embed');

    // Shell replies with init + handoff
    shim1.win.dispatchMessage(env.frameOrigins[0], {
      wrendns: 1, type: 'init', doc_id: emb.docId, contract: 1, companion: 'xdr', label: 'XDR', node: 'pi-01', via: 'lan',
      route: { path: '/alerts', query: '?q=1', fragment: '' }, route_from: 'load',
      theme: { scheme: 'dark', tokens: { '--brand-surface': '#0e1822', '--brand-ink': '#e9f1f8', '--evil-token': 'red' } },
      locale: 'en-US',
    });
    assert.equal(globalThis.document.documentElement.dataset.theme, 'dark');
    assert.equal(shim1.styles.get('--brand-surface'), '#0e1822');
    assert.equal(shim1.styles.has('--evil-token'), false, 'non-allowlisted CSS property ignored');
    assert.equal(shim1.ss.get('wrendns_companion_scheme'), 'dark');

    const { ticket } = env.mintTicket({ nonce: helloMsg.nonce, sid: sid1 });
    shim1.win.dispatchMessage(env.frameOrigins[0], { wrendns: 1, type: 'handoff', doc_id: emb.docId, ticket, request_id: null });
    await new Promise((r) => setTimeout(r, 40));

    assert.deepEqual(shim1.replacedLocations, ['/alerts?q=1']);
    assert.ok(jar['__Host-wrendns_companion_session'], 'wrendns session cookie minted');
    emb.destroy();
  } finally {
    shim1.cleanup();
  }

  // 3. connectApp: hello(app) -> init -> navigated, theme, fetchWithSession 401 single-flight reauth, step_up, 409 local_session -> embed, signed_out -> POST end
  const shim2 = installBrowserShim({ origin: env.stub.origin, pathname: '/alerts', search: '?q=1', ca, jar });
  try {
    let signedOutEvent = null;
    let sessionChangedEvent = null;
    const app = helper.connectApp({
      onSignedOut: (m) => { signedOutEvent = m; },
      onSessionChanged: (b) => { sessionChangedEvent = b; },
    });
    await app.ready;
    assert.equal(app.sid, sid1);

    const appHello = shim2.postedToParent[0].msg;
    assertValid(SCHEMAS.messages, appHello, 'helper app hello');
    assert.equal(appHello.doc, 'app');
    assert.equal(appHello.nonce, undefined);

    // init triggers immediate navigated
    shim2.win.dispatchMessage(env.frameOrigins[0], {
      wrendns: 1, type: 'init', doc_id: app.docId, contract: 1, companion: 'xdr', label: 'XDR', node: 'pi-01', via: 'lan',
      route: { path: '/ignored', query: '', fragment: '' }, route_from: 'load',
      theme: { scheme: 'light', tokens: { '--brand-surface': '#f5f9fc' } }, locale: 'en-US',
    });
    const navMsg = shim2.postedToParent.find((p) => p.msg.type === 'navigated')?.msg;
    assert.ok(navMsg);
    assertValid(SCHEMAS.messages, navMsg, 'helper navigated');
    assert.equal(navMsg.path, '/alerts');

    // fetchWithSession sends WrenDNS-Embedded: 1 & WrenDNS-Sid -> 200!
    const okRes = await app.fetchWithSession('/api/items');
    assert.equal(okRes.status, 200);

    // Expire server session -> TWO concurrent 401s trigger ONE single-flight reauth!
    env.state.sessions.clear();
    const sid2 = rand22();
    const pA = app.fetchWithSession('/api/items');
    const pB = app.fetchWithSession('/api/items');
    await new Promise((r) => setTimeout(r, 40));
    const reauthMsgs = shim2.postedToParent.filter((p) => p.msg.type === 'reauth');
    assert.equal(reauthMsgs.length, 1, 'concurrent 401s must coalesce to single-flight reauth');
    assertValid(SCHEMAS.messages, reauthMsgs[0].msg, 'helper reauth');

    const { ticket: tReauth } = env.mintTicket({ nonce: reauthMsgs[0].msg.nonce, sid: sid2 });
    shim2.win.dispatchMessage(env.frameOrigins[0], {
      wrendns: 1, type: 'handoff', doc_id: app.docId, ticket: tReauth, request_id: reauthMsgs[0].msg.request_id,
    });
    const [rA, rB] = await Promise.all([pA, pB]);
    assert.equal(rA.status, 200);
    assert.equal(rB.status, 200);
    assert.equal(app.sid, sid2);

    // requestStepUp -> step_up message -> handoff -> destructive API succeeds!
    const suP = app.requestStepUp({ reason: 'Isolate host', action: 'isolate_host', requireSecondFactor: true });
    await new Promise((r) => setTimeout(r, 30));
    const suMsg = shim2.postedToParent.find((p) => p.msg.type === 'step_up')?.msg;
    assert.ok(suMsg);
    assertValid(SCHEMAS.messages, suMsg, 'helper step_up');
    const { ticket: tSu } = env.mintTicket({
      nonce: suMsg.nonce, sid: sid2, purpose: 'step_up', step_up_action: 'isolate_host', step_up_amr: ['pwd', 'otp'],
    });
    shim2.win.dispatchMessage(env.frameOrigins[0], {
      wrendns: 1, type: 'handoff', doc_id: app.docId, ticket: tSu, request_id: suMsg.request_id,
    });
    const suResult = await suP;
    assert.equal(suResult.ok, true);
    const destRes = await app.fetchWithSession('/api/destructive', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'isolate_host' }),
    });
    assert.equal(destRes.status, 200);

    // openTab & openNode produce valid schema messages
    app.openTab({ path: '/alerts/4711' });
    app.openNode('queries', { client: '192.0.2.50' });
    assertValid(SCHEMAS.messages, shim2.postedToParent.find((p) => p.msg.type === 'open_tab').msg, 'helper open_tab');
    assertValid(SCHEMAS.messages, shim2.postedToParent.find((p) => p.msg.type === 'open_node').msg, 'helper open_node');

    // AC 2a: application document receiving 409 local_session replaces itself with embed entry (no reauth)!
    const savedCookie = jar['__Host-wrendns_companion_session'];
    const { cookieVal: localCookie } = env.state.createLocalSession({ name: 'local-root' });
    jar['__Host-wrendns_companion_session'] = localCookie;
    const localConflict = await app.fetchWithSession('/api/items');
    assert.equal(localConflict.status, 409);
    assert.equal(shim2.replacedLocations.at(-1), '/.well-known/wrendns-companion/v1/embed?route=%2Falerts%3Fq%3D1');

    // Restore wrendns session, then test 409 session_changed callback!
    jar['__Host-wrendns_companion_session'] = savedCookie;
    app.setSid(rand22()); // mismatch
    const changedRes = await app.fetchWithSession('/api/items');
    assert.equal(changedRes.status, 409);
    assert.equal(sessionChangedEvent?.code, 'session_changed');

    // signed_out -> POST end {sid} -> session cleared on server!
    app.setSid(sid2);
    shim2.win.dispatchMessage(env.frameOrigins[0], { wrendns: 1, type: 'signed_out', doc_id: app.docId, sid: sid2 });
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(signedOutEvent?.sid, sid2);
    const afterEnd = await reqRaw(`${env.stub.url}/.well-known/wrendns-companion/v1/session`, {
      ca, headers: { Cookie: cookieHeader(jar) },
    });
    assert.equal(afterEnd.json.source, 'none', 'POST end cleared wrendns session');

    app.destroy();
  } finally {
    shim2.cleanup();
    await env.close();
  }
});

await test('AC 2a & AC 3: startEmbed top-level, startCallback tab flow, rate_limited single retry, pairing_needed & cursor_expired', async () => {
  const env = await startLiveEnv();
  const ca = env.stub.certs.caPem;
  const origin = env.stub.origin;
  const base = `${env.stub.url}/.well-known/wrendns-companion/v1`;

  try {
    // 1. startEmbed at top-level (window.parent === window): NO pre-session, moves straight to checked route.
    const topShim = installBrowserShim({ origin, embedded: false, search: '?route=%2Falerts%2F42', ca });
    try {
      assert.equal(helper.isEmbedded(), false);
      const r = await helper.startEmbed();
      assert.equal(r.embedded, false);
      assert.deepEqual(topShim.replacedLocations, ['/alerts/42']);
      assert.equal(env.state.preSessions.size, 0);
    } finally {
      topShim.cleanup();
    }

    // 2. startCallback: valid tab ticket -> location.replace(route); failed tab ticket -> launch?error=...&return=...&route=...
    const jar = {};
    const pTab = await reqRaw(`${base}/pre-session`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin },
      body: JSON.stringify({ purpose: 'signin', mode: 'tab', return: 'https://192.0.2.11:8053', route: '/alerts/99' }),
    });
    extractCookies(pTab.headers['set-cookie'], jar);
    const { ticket: tabTok } = env.mintTicket({ nonce: pTab.json.nonce });
    const cbShim = installBrowserShim({ origin, embedded: false, ca, jar });
    try {
      await helper.startCallback({ ticket: tabTok });
      assert.deepEqual(cbShim.replacedLocations, ['/alerts/99']);
    } finally {
      cbShim.cleanup();
    }

    // Late tab ticket on startCallback -> redirects to launch?error=presession_expired&return=...&route=...
    const pTabLate = await reqRaw(`${base}/pre-session`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ purpose: 'signin', mode: 'tab', return: 'https://192.0.2.11:8053', route: '/alerts/100' }),
    });
    env.advanceSec(610);
    const { ticket: lateTabTok } = env.mintTicket({ nonce: pTabLate.json.nonce });
    const cbLateShim = installBrowserShim({ origin, embedded: false, ca, jar });
    try {
      await helper.startCallback({ ticket: lateTabTok });
      assert.equal(cbLateShim.replacedLocations.length, 1);
      assert.ok(cbLateShim.replacedLocations[0].startsWith('/.well-known/wrendns-companion/v1/launch?'));
      assert.ok(cbLateShim.replacedLocations[0].includes('error=presession_expired'));
      assert.ok(cbLateShim.replacedLocations[0].includes('route=%2Falerts%2F100'));
    } finally {
      cbLateShim.cleanup();
    }

    // 3. pairing_needed via 401 token_invalid -> health degraded/pairing_needed, handoff refuses with 503 poll_failing, new pairing bundle recovers!
    const mergeRes = env.state.mergeNodeAnswers([{ fromNode: 'pi-01', status: 401, errorCode: 'token_invalid' }]);
    assert.equal(mergeRes.action, 'pairing_needed');
    assert.equal(env.state.health().reason, 'pairing_needed');
    const pPair = await reqRaw(`${base}/pre-session`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ purpose: 'signin', mode: 'frame' }),
    });
    const hPair = await reqRaw(`${base}/handoff`, {
      method: 'POST', ca, headers: { 'Content-Type': 'application/json', Origin: origin, Cookie: cookieHeader(jar) },
      body: JSON.stringify({ ticket: env.mintTicket({ nonce: pPair.json.nonce }).ticket }),
    });
    assert.equal(hPair.status, 503);
    assert.equal(hPair.json.code, 'poll_failing');

    // Recover by importing a fresh pairing bundle
    env.state.importPairingBundle({
      schema: 'wrendns.companion.pairing/1',
      contract: 1,
      companion_id: 'xdr',
      label: 'XDR',
      issuer: env.issuer,
      token: 'wdt_rotated_secret_token_9999999',
      upstream: origin,
      members: [{ node: 'pi-01', api: ['https://pi-01.home.example.net:8443'], tls_pins: ['webpki'] }],
      jwks: { keys: [env.keyPi01.jwk] },
      frame_origins: env.frameOrigins,
      launch_origins: env.launchOrigins,
      shells: [{ node: 'pi-01', frame: ['https://pi-01.home.example.net'], launch: ['https://pi-01.home.example.net', 'https://192.0.2.11:8053'] }],
      created_at: '2026-11-29T10:00:00Z',
    });
    assert.equal(env.state.health().status, 'ok');

    // 4. cursor_expired ends sessions with latestIat > 24 h ago
    env.state.sessions.set('old-sess', {
      source: 'wrendns', node: 'pi-01', sid: rand22(), latestIat: env.state.nowSec() - 90_000, expiresAt: env.state.nowSec() + 3600,
    });
    env.state.applyCursorExpired('pi-01');
    assert.equal(env.state.sessions.has('old-sess'), false);
  } finally {
    await env.close();
  }
});

// ============================================================================================
// Names of its own (contract section 17, REQ: API-917): the code and the signatures, computed here
// from the contract's text alone
// ============================================================================================

await test('Section 17: the commit, the code, the signed calls and the new key match the vectors', () => {
  const v = JSON.parse(readFileSync(join(ROOT, 'docs', 'companions', 'vectors', 'name-grant-vectors.json'), 'utf8'));
  const raw = (s) => Buffer.from(s, 'base64url');
  const sha = (b) => createHash('sha256').update(b).digest();
  const text = (purpose, parts) => Buffer.concat([
    Buffer.from(purpose),
    ...parts.flatMap((p) => {
      const b = Buffer.isBuffer(p) ? p : Buffer.from(String(p));
      const n = Buffer.alloc(4);
      n.writeUInt32BE(b.length);
      return [n, b];
    }),
  ]);
  const privateKey = (seed) => createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), raw(seed)]),
    format: 'der',
    type: 'pkcs8',
  });

  const commit = sha(Buffer.concat([Buffer.from('wrendns-names-commit/1'), raw(v.commit.nonceC)]));
  assert.equal(commit.toString('base64url'), v.commit.commit);

  const c = v.code;
  const hash = sha(text('wrendns-names-code/1', [
    v.issuer, raw(c.nodeSpkiSha256), raw(v.publicKey), c.id, c.label, c.address, raw(c.nonceC), raw(c.nonceN),
  ]));
  let bits = BigInt('0x' + hash.subarray(0, 5).toString('hex'));
  let code = '';
  for (let i = 0; i < 8; i += 1) {
    code = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'[Number(bits & 31n)] + code;
    bits >>= 5n;
  }
  assert.equal(code, c.code);

  for (const call of v.calls) {
    const h = Object.fromEntries(call.header.split(';').map((p) => [p.slice(0, p.indexOf('=')), p.slice(p.indexOf('=') + 1)]));
    const message = text('wrendns-names-call/1', [
      call.method, call.path, sha(Buffer.from(call.body)), v.issuer, h.id, h.address, h.mac ?? '', h.counter, h.instance,
    ]);
    assert.equal(message.toString('hex'), call.messageHex);
    assert.equal(sign(null, message, privateKey(v.seed)).toString('base64url'), h.sig);
  }

  // The request names the reads that it wants; the answers have these fields and no others.
  assert.equal(v.request.commit, v.commit.commit);
  assert.deepEqual(v.request.reads, ['devices', 'home_assistant']);
  assert.ok(v.calls.some((x) => x.method === 'POST' && x.path.endsWith('/devices') && JSON.parse(x.body).addresses.length === 2));
  assert.ok(v.calls.some((x) => x.method === 'GET' && x.path.endsWith('/home-assistant') && x.body === ''));
  // The second address of the call isn't in the answer: unknown, or nothing may be told of it.
  assert.equal(v.answers.devices.devices.length, 1);
  assert.deepEqual(Object.keys(v.answers.devices.devices[0]).sort(), ['address', 'cmdbId', 'mac', 'name']);
  assert.deepEqual(Object.keys(v.answers.homeAssistant.homeAssistant[0]).sort(), ['name', 'url']);

  // Reached at another address than it calls from: the code and the call have the reached one.
  const s = v.separateAddress;
  assert.equal(s.request.separateAddress, true);
  assert.notEqual(s.request.address, s.callsFrom);
  const other = sha(text('wrendns-names-code/1', [
    v.issuer, raw(c.nodeSpkiSha256), raw(v.publicKey), c.id, c.label, s.request.address, raw(c.nonceC), raw(c.nonceN),
  ]));
  let otherBits = BigInt('0x' + other.subarray(0, 5).toString('hex'));
  let otherCode = '';
  for (let i = 0; i < 8; i += 1) {
    otherCode = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'[Number(otherBits & 31n)] + otherCode;
    otherBits >>= 5n;
  }
  assert.equal(otherCode, s.code);
  const sh = Object.fromEntries(s.call.header.split(';').map((p) => [p.slice(0, p.indexOf('=')), p.slice(p.indexOf('=') + 1)]));
  assert.equal(sh.address, s.request.address);
  const signed = text('wrendns-names-call/1', [
    s.call.method, s.call.path, sha(Buffer.from(s.call.body)), v.issuer, sh.id, sh.address, sh.mac ?? '', sh.counter, sh.instance,
  ]);
  assert.equal(signed.toString('hex'), s.call.messageHex);
  assert.equal(sign(null, signed, privateKey(v.seed)).toString('base64url'), sh.sig);

  const k = v.newKey;
  const message = text('wrendns-names-key/1', [v.issuer, 'films-app', k.publicKey, k.counter]);
  assert.equal(message.toString('hex'), k.messageHex);
  assert.equal(sign(null, message, privateKey(k.seed)).toString('base64url'), k.proof);
});

// ============================================================================================
// A certificate (contract section 17.8, REQ: API-918): the request's one form, built here from the
// contract's text alone
// ============================================================================================

await test('Section 17.8: the certificate request of the vectors has the one form that is taken', () => {
  const v = JSON.parse(readFileSync(join(ROOT, 'docs', 'companions', 'vectors', 'name-grant-vectors.json'), 'utf8'));
  const tlv = (tag, ...parts) => {
    const body = Buffer.concat(parts);
    const n = body.length;
    const len = n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255];
    return Buffer.concat([Buffer.from([tag, ...len]), body]);
  };
  const hex = (s) => Buffer.from(s.replaceAll(' ', ''), 'hex');
  const ecKey = hex('30 59 30 13 06 07 2a 86 48 ce 3d 02 01 06 08 2a 86 48 ce 3d 03 01 07 03 42 00');
  const algorithm = hex('30 0a 06 08 2a 86 48 ce 3d 04 03 02');

  const put = v.calls.find((c) => c.method === 'PUT' && c.path.endsWith('/certificate'));
  const csr = Buffer.from(JSON.parse(put.body).csr, 'base64url');
  assert.ok(csr.length <= 1024);
  const at = csr.indexOf(ecKey) + ecKey.length;
  const point = csr.subarray(at, at + 65);
  assert.equal(point[0], 0x04);

  const name = Buffer.from(v.answers.certificateReady.name);
  const altName = tlv(0x30, hex('06 03 55 1d 11'), tlv(0x04, tlv(0x30, tlv(0x82, name))));
  const attribute = tlv(0x30, hex('06 09 2a 86 48 86 f7 0d 01 09 0e'), tlv(0x31, tlv(0x30, altName)));
  const info = tlv(0x30, hex('02 01 00 30 00'), ecKey, point, tlv(0xa0, attribute));
  assert.equal(info.length, 3 + name.length + 128);

  const inside = csr.subarray(3);
  const head = Buffer.concat([info, algorithm]);
  assert.deepEqual(inside.subarray(0, head.length), head);
  const bits = inside.subarray(head.length);
  assert.equal(bits[0], 0x03);
  assert.equal(bits[2], 0x00);
  const signature = bits.subarray(3);
  assert.deepEqual(tlv(0x30, head, tlv(0x03, Buffer.from([0]), signature)), csr);

  const spki = Buffer.concat([ecKey, point]);
  const key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  assert.ok(verify('sha256', info, key, signature));
  const requestKey = `spki_sha256:${createHash('sha256').update(spki).digest('base64url')}`;
  assert.equal(v.answers.certificateReady.requestKey, requestKey);
  assert.equal(v.answers.recordsCertificate.requestKey, requestKey);
});

// ============================================================================================
// Edge facts (contract section 20, REQ: API-921)
// ============================================================================================

const EDGE_FACTS = JSON.parse(readFileSync(join(ROOT, 'docs', 'companions', 'vectors', 'edge-facts-samples.json'), 'utf8'));

await test('Section 20: the samples match edge-facts.schema.json, and what the contract forbids does not', () => {
  const schema = SCHEMAS['edge-facts'];
  for (const [name, sample] of Object.entries(EDGE_FACTS)) assertValid(schema, sample, name);
  const broken = (change) => {
    const facts = structuredClone(EDGE_FACTS.read);
    change(facts.routers[0].port_forwards);
    return validateSchema(schema, facts).length > 0;
  };
  assert.ok(broken((p) => (p.state = 'open')), 'a state of its own');
  assert.ok(broken((p) => delete p.read_time), 'a list says when it was read');
  assert.ok(broken((p) => (p.entries = Array(257).fill(p.entries[0]))), 'more than 256 entries');
  assert.ok(broken((p) => (p.entries[0].outside_ports = [{ from: 0, to: 1 }])), 'port 0');
  assert.ok(broken((p) => delete p.entries[0].unclear), 'an entry says whether it is clear');
  assert.equal(EDGE_FACTS.failed.routers[0].port_forwards.state, 'failed');
  assert.ok(EDGE_FACTS.failed.routers[0].port_forwards.entries.length, 'a failed read keeps the list');
  assert.equal(EDGE_FACTS.none.routers[0].port_forwards.entries, null, 'unknown is not an empty list');
});

await test('Section 20: the call answers 200 with no-store, 403 without the right, and 404 on an older node', async () => {
  const path = '/api/v1/companions/self/edge-facts';
  const node = await createNodeStub({ facts: EDGE_FACTS.read, token: 'wdt_a_b', path, offCode: 'companion_edge_facts_off' });
  const call = (token) => reqRaw(`${node.url}${path}`, { headers: { authorization: `Bearer ${token}` } });
  try {
    const ok = await call('wdt_a_b');
    assert.equal(ok.status, 200);
    assert.equal(ok.headers['cache-control'], 'no-store');
    assertValid(SCHEMAS['edge-facts'], ok.json, 'answer');
    assert.equal((await call('wdt_c_d')).status, 401);
    node.state.mode = 'off';
    assert.equal((await call('wdt_a_b')).json.code, 'companion_edge_facts_off');
    node.state.mode = 'old';
    assert.equal((await call('wdt_a_b')).status, 404);
  } finally {
    await node.close();
  }
});

// ============================================================================================
// Node facts (contract section 18, REQ: API-920)
// ============================================================================================

const NODE_FACTS = JSON.parse(readFileSync(join(ROOT, 'docs', 'companions', 'vectors', 'node-facts-samples.json'), 'utf8'));

await test('Section 18: the samples match node-facts.schema.json, and what the contract forbids does not', () => {
  const schema = SCHEMAS['node-facts'];
  for (const [name, sample] of Object.entries(NODE_FACTS)) assertValid(schema, sample, name);
  const broken = (change) => {
    const facts = structuredClone(NODE_FACTS.forwarding);
    change(facts);
    return validateSchema(schema, facts).length > 0;
  };
  for (const host of ['dns.example.org/dns-query', 'user@dns.example.org', 'dns.example.org?id=1', 'x'.repeat(254)]) {
    assert.ok(broken((f) => (f.upstreams[0].host = host)), `host ${host}`);
  }
  assert.ok(broken((f) => (f.upstreams = Array(65).fill(f.upstreams[0]))), 'more than 64 upstreams');
  assert.ok(broken((f) => (f.addresses = Array(17).fill('192.0.2.1'))), 'more than 16 addresses');
  assert.ok(broken((f) => delete f.valid_for_s), 'an answer says how long it counts');
});

await test('Section 18: the call answers 200 with no-store, 403 without the right, and 404 on an older node', async () => {
  const node = await createNodeStub({ facts: NODE_FACTS.forwarding, token: 'wdt_a_b' });
  const call = (token) =>
    reqRaw(`${node.url}/api/v1/companions/self/node-facts`, { headers: { authorization: `Bearer ${token}` } });
  try {
    const ok = await call('wdt_a_b');
    assert.equal(ok.status, 200);
    assert.equal(ok.headers['cache-control'], 'no-store');
    assertValid(SCHEMAS['node-facts'], ok.json, 'answer');
    assert.equal((await call('wdt_c_d')).status, 401);
    node.state.mode = 'off';
    assert.equal((await call('wdt_a_b')).json.code, 'companion_node_facts_off');
    node.state.mode = 'old';
    assert.equal((await call('wdt_a_b')).status, 404);
  } finally {
    await node.close();
  }
});

await test('Section 18.2: only traffic from the node to what is stated, for as long as the answer counts', () => {
  const facts = NODE_FACTS.forwarding;
  const now = Date.parse(facts.time) + 1000;
  const flow = { from: '192.0.2.11', to: '203.0.113.5', port: 443, transport: 'tcp' };
  const is = (change, f = facts, at = now) => expectedByNodeFacts(f, { ...flow, ...change }, at);
  assert.ok(is({}));
  assert.ok(is({ from: '192.0.2.10' }), 'the shared address while the node holds it');
  assert.ok(is({ to: '198.51.100.20', port: 853 }));
  assert.ok(is({ to: '192.0.2.1', port: 53, transport: 'udp' }), 'the lookup of a host name');
  assert.ok(is({ to: '198.51.100.99', toName: 'tunnel.example.com', port: 443 }));
  assert.ok(!is({ from: '192.0.2.99' }), 'another device');
  assert.ok(!is({ port: 8443 }), 'another port');
  assert.ok(!is({ transport: 'udp' }), 'another transport');
  assert.ok(!is({ to: '203.0.113.99' }), 'another server');
  assert.ok(!is({ to: '203.0.113.99', port: 53, transport: 'udp' }));
  assert.ok(!is({}, facts, now + 300_000), 'the answer is old');
  assert.ok(!is({}, null), 'the pairing ended');

  const root = NODE_FACTS.from_root;
  const ask = { from: '192.0.2.12', to: '203.0.113.99', port: 53, transport: 'udp' };
  assert.ok(expectedByNodeFacts(root, ask, now), 'every name server on port 53');
  assert.ok(expectedByNodeFacts(root, { ...ask, transport: 'tcp' }, now));
  for (const port of [443, 853, 5353]) assert.ok(!expectedByNodeFacts(root, { ...ask, port }, now), `port ${port}`);
  assert.ok(!expectedByNodeFacts(root, { ...ask, from: '192.0.2.10' }, now), 'a shared address it does not hold');
});

// ============================================================================================
// Summary
// ============================================================================================

if (failures.length > 0) {
  console.error(`\nCompanion conformance suite FAILED: ${failures.length} failed, ${passed} passed.`);
  process.exit(1);
}
console.log(`Companion conformance suite OK: ${passed} test group(s) passed (45 ticket vectors, 8 Stage 2 assertion vectors, 12 JSON Schemas, all AC 2a & AC 3 flows).`);
