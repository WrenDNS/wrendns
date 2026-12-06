// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.23, ADR-1121): Reusable HTTPS Companion Contract v1 conformance stub server.
// Implements every companion endpoint of §7.14.3 and every session/framing/cookie rule of §7.14.6
// and §7.14.12 using Node.js standard library only. Suitable for standalone testing and for
// WrenDNS node / Playwright integration tests (T31.22, T31.24, T31.25).

import { createServer as createHttps } from 'node:https';
import { createServer as createHttp } from 'node:http';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { makeTestCerts } from './certs.mjs';
import { CompanionState, checkRoute } from './verifier.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const HELPER_PATH = join(HERE, '..', '..', 'docs', 'companions', 'wrendns-companion.js');
const WK = '/.well-known/wrendns-companion/v1/';
const SESSION_COOKIE = '__Host-wrendns_companion_session';
const PRE_COOKIE = '__Host-wrendns_companion_pre';
const JWS_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

const escHtml = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function parseCookies(req) {
  const map = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      const name = part.slice(0, idx).trim();
      const val = part.slice(idx + 1).trim();
      // Keep the first matching __Host- value; unprefixed cookies are ignored on HTTPS (§7.14.6).
      if (!Object.hasOwn(map, name)) map[name] = val;
    }
  }
  return map;
}

async function readBody(req, limit = 64 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > limit) throw new Error('body_too_large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function send(res, status, headers, body = '') {
  res.writeHead(status, headers);
  res.end(body);
}

function sendJson(res, status, obj, extraHeaders = {}) {
  send(
    res,
    status,
    {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      ...extraHeaders,
    },
    JSON.stringify(obj),
  );
}

function preCookieHeader(val) {
  return `${PRE_COOKIE}=${val}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=1800`;
}

function sessionCookieHeader(val) {
  return `${SESSION_COOKIE}=${val}; Path=/; Secure; HttpOnly; SameSite=Strict`;
}

function clearSessionCookieHeader() {
  return `${SESSION_COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0`;
}

function sameOriginWriteOk(req, selfOrigin) {
  const o = req.headers.origin;
  const sfs = req.headers['sec-fetch-site'];
  if (!o || o !== selfOrigin) return false;
  if (sfs && sfs !== 'same-origin') return false;
  return true;
}

function sessionGetOriginOk(req, selfOrigin) {
  // §7.14.1: GET session allows absent Origin; refuses foreign Origin or present non-same-origin Sec-Fetch-Site.
  const o = req.headers.origin;
  const sfs = req.headers['sec-fetch-site'];
  if (sfs && sfs !== 'same-origin') return false;
  if (o && o !== selfOrigin) return false;
  return true;
}

function hasEncodedContractPath(rawUrl) {
  const rawPath = String(rawUrl || '').split('?')[0];
  return /%[0-9a-fA-F]{2}/.test(rawPath);
}

const EMBED_JS = `// SPDX-License-Identifier: AGPL-3.0-or-later
import { startEmbed } from '/assets/wrendns-companion.js';
const box = document.getElementById('status');
startEmbed({
  onLocalSession(info, actions) {
    box.textContent = info.error;
    window.__conformanceLocalChoice = { info, actions };
  },
  onRefused(msg) { box.textContent = 'refused:' + msg.code; },
  onError(err) { box.textContent = 'error:' + (err && err.code || 'internal'); },
});
`;

const CALLBACK_JS = `// SPDX-License-Identifier: AGPL-3.0-or-later
import { startCallback } from '/assets/wrendns-companion.js';
const box = document.getElementById('status');
startCallback({
  onLocalSession(info, actions) {
    box.textContent = info.error;
    window.__conformanceLocalChoice = { info, actions };
  },
  onError(err) { box.textContent = 'error:' + (err && err.code || 'internal'); },
});
`;

const LAUNCH_JS = `// SPDX-License-Identifier: AGPL-3.0-or-later
import { checkRoute } from '/assets/wrendns-companion.js';
const q = new URLSearchParams(location.search);
const box = document.getElementById('status');
if (q.get('step_up') === '1') {
  box.textContent = 'Start this from ' + (document.body.dataset.label || 'companion') + "'s own page";
} else if (q.get('error')) {
  box.textContent = 'error:' + q.get('error');
} else {
  const ret = q.get('return');
  const route = checkRoute(q.get('route') || '/', '/').route;
  fetch('/.well-known/wrendns-companion/v1/pre-session', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ purpose: 'signin', mode: 'tab', return: ret, route }),
  }).then(async (r) => {
    const a = await r.json();
    if (!r.ok) { box.textContent = 'error:' + a.code; return; }
    location.replace(ret + '/#/c-launch/' + a.companion_id + '?nonce=' + a.nonce);
  });
}
`;

const APP_JS = `// SPDX-License-Identifier: AGPL-3.0-or-later
import { connectApp } from '/assets/wrendns-companion.js';
window.__conformanceApp = connectApp({
  onRoute(m) { document.getElementById('route').textContent = m.path + (m.query || ''); },
  onSignedOut() { document.getElementById('status').textContent = 'signed_out'; },
  onSessionChanged() { document.getElementById('status').textContent = 'session_changed'; },
});
`;

/**
 * Create a live HTTPS (and optional plain-HTTP) conformance stub companion.
 */
export async function createCompanionStub({
  state: externalState = null,
  stateOptions = {},
  host = '127.0.0.1',
  port = 0,
  plainPort = null,
  certNames = ['xdr.home.example.net', 'localhost'],
  certIps = ['127.0.0.1'],
  onRevoke = null,
  stepUpWindowSec = 300,
} = {}) {
  const certs = makeTestCerts({ names: certNames, ips: certIps });
  const state = externalState || new CompanionState(stateOptions);
  const helperSource = readFileSync(HELPER_PATH, 'utf8');
  let revokeCalls = 0;

  function pageHeaders({ frameAncestors, allowFraming = true }) {
    const anc = frameAncestors ?? (allowFraming ? state.currentFrameAncestors() : "'none'");
    const headers = {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'Referrer-Policy': 'no-referrer',
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': `default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors ${anc}`,
    };
    if (anc === "'none'") headers['X-Frame-Options'] = 'DENY';
    return headers;
  }

  function manifestBody() {
    return {
      schema: 'wrendns.companion.manifest/1',
      contract: 1,
      id: state.companionId,
      name: state.label,
      version: '1.0.0-conformance',
      publisher: 'WrenDNS Conformance Stub',
      pages: [
        { id: 'overview', label: 'Overview', path: '/' },
        { id: 'alerts', label: 'Alerts', path: '/alerts' },
      ],
      section_hint: 'Monitor',
      icon_hint: 'anomalies',
      roles: {
        viewer: state.roleMap.viewer || 'viewer',
        operator: state.roleMap.operator || 'analyst',
        admin: state.roleMap.admin || 'admin',
      },
    };
  }

  async function handleRequest(req, res, { isHttps }) {
    const rawUrl = req.url || '/';
    const selfOrigin = state.origin;
    const url = new URL(rawUrl, selfOrigin);
    const path = url.pathname;
    const method = req.method || 'GET';
    const cookies = parseCookies(req);
    const remoteAddr = req.headers['x-test-client-ip'] || req.socket?.remoteAddress || '127.0.0.1';

    // 1. Contract endpoints under /.well-known/wrendns-companion/v1/
    //    Check both decoded path and raw URL so encoded /.well-known/%2e... is caught and answered 404!
    const rawPathLower = rawUrl.split('?')[0].toLowerCase();
    let decodedPathLower = '';
    try {
      decodedPathLower = decodeURIComponent(rawPathLower);
    } catch {
      return send(res, 404, { 'Content-Type': 'text/plain' }, 'not found');
    }
    if (decodedPathLower.startsWith('/.well-known/wrendns-companion/') || path.startsWith('/.well-known/wrendns-companion/')) {
      if (hasEncodedContractPath(rawUrl) || !rawUrl.split('?')[0].startsWith(WK)) {
        return send(res, 404, { 'Content-Type': 'text/plain' }, 'not found');
      }
      const ep = path.slice(WK.length);

      // Endpoints allowed over upstream probe even on plain HTTP test listener: manifest, health, revoke.
      if (ep === 'manifest' && method === 'GET') {
        return sendJson(res, 200, manifestBody());
      }
      if (ep === 'health' && method === 'GET') {
        return sendJson(res, 200, state.health());
      }
      if (ep === 'revoke' && method === 'POST') {
        await readBody(req, 4096).catch(() => '');
        const now = state.nowSec();
        revokeCalls += 1;
        if (onRevoke && now - state.lastRevokeRefreshSec >= 60) {
          state.lastRevokeRefreshSec = now;
          Promise.resolve(onRevoke()).catch(() => {});
        }
        return send(res, 204, { 'Cache-Control': 'no-store' });
      }

      // All other contract endpoints MUST answer 404 over plain HTTP (§7.14.1).
      if (!isHttps) {
        return send(res, 404, { 'Content-Type': 'text/plain' }, 'not found');
      }

      if (ep === 'frame-origins' && method === 'GET') {
        return sendJson(
          res,
          200,
          { frame_origins: state.enabled && !state.removed ? state.frameOrigins : [] },
          { 'Cache-Control': 'max-age=60' },
        );
      }

      if (ep === 'embed' && method === 'GET') {
        return send(
          res,
          200,
          pageHeaders({ allowFraming: true }),
          `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${escHtml(state.label)}</title>` +
            `<script type="module" src="/assets/embed.js"></script></head><body><p id="status">loading</p></body></html>`,
        );
      }

      if (ep === 'launch' && method === 'GET') {
        if (url.searchParams.get('step_up') === '1') {
          return send(
            res,
            400,
            pageHeaders({ frameAncestors: "'none'" }),
            `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${escHtml(state.label)}</title></head>` +
              `<body><p id="status">Start this from ${escHtml(state.label)}'s own page</p></body></html>`,
          );
        }
        return send(
          res,
          200,
          pageHeaders({ frameAncestors: "'none'" }),
          `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${escHtml(state.label)}</title>` +
            `<script type="module" src="/assets/launch.js"></script></head><body data-label="${escHtml(state.label)}"><p id="status">launching</p></body></html>`,
        );
      }

      if (ep === 'session' && method === 'GET') {
        if (!sessionGetOriginOk(req, selfOrigin)) {
          return sendJson(res, 403, { error: `${state.label} refused a request from another page.`, code: 'origin_refused' });
        }
        // On HTTPS, read ONLY __Host- session cookie; ignore all other cookie names (§7.14.6).
        const s = state.getSessionByCookie(cookies[SESSION_COOKIE]);
        const payload = s
          ? {
              companion_id: state.companionId,
              label: state.label,
              source: s.source,
              name: s.name,
              ...(s.sid ? { sid: s.sid } : {}),
              role: s.role,
            }
          : { companion_id: state.companionId, label: state.label, source: 'none' };
        return sendJson(res, 200, payload);
      }

      if (ep === 'pre-session' && method === 'POST') {
        if (!sameOriginWriteOk(req, selfOrigin)) {
          return sendJson(res, 403, { error: `${state.label} refused a request from another page.`, code: 'origin_refused' });
        }
        let body;
        try {
          body = JSON.parse(await readBody(req, 16 * 1024));
        } catch {
          return sendJson(res, 400, { error: `${state.label} could not read the request.`, code: 'bad_request' });
        }
        const out = state.createPreSession({
          body,
          bindingCookie: cookies[PRE_COOKIE] || null,
          sessionCookie: cookies[SESSION_COOKIE] || null,
          remoteAddr,
        });
        const extra = { ...(out.headers || {}) };
        if (out.bindingCookie) extra['Set-Cookie'] = preCookieHeader(out.bindingCookie);
        return sendJson(res, out.status, out.body, extra);
      }

      if (ep === 'handoff' && method === 'POST') {
        if (!sameOriginWriteOk(req, selfOrigin)) {
          return sendJson(res, 403, { error: `${state.label} refused a request from another page.`, code: 'origin_refused' });
        }
        let body;
        try {
          body = JSON.parse(await readBody(req, 16 * 1024));
        } catch {
          return sendJson(res, 400, { error: `${state.label} could not read the request.`, code: 'bad_request' });
        }
        const out = await state.handoff({
          body,
          bindingCookie: cookies[PRE_COOKIE] || null,
          sessionCookie: cookies[SESSION_COOKIE] || null,
        });
        const setCookies = [];
        if (out.bindingCookie) setCookies.push(preCookieHeader(out.bindingCookie));
        if (out.sessionCookie) setCookies.push(sessionCookieHeader(out.sessionCookie));
        const extra = setCookies.length ? { 'Set-Cookie': setCookies } : {};
        if (out.status === 204) {
          return send(res, 204, { 'Cache-Control': 'no-store', ...extra });
        }
        return sendJson(res, out.status, out.body, extra);
      }

      if (ep === 'callback' && method === 'POST') {
        const reqOrigin = req.headers.origin;
        if (!reqOrigin || reqOrigin === 'null' || !state.launchOrigins.includes(reqOrigin)) {
          return send(
            res,
            403,
            pageHeaders({ frameAncestors: "'none'" }),
            `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${escHtml(state.label)}</title></head>` +
              `<body data-code="origin_refused"><p>${escHtml(state.label)} refused a request from another page.</p></body></html>`,
          );
        }
        if (!state.enabled || state.removed) {
          return send(
            res,
            403,
            pageHeaders({ frameAncestors: "'none'" }),
            `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${escHtml(state.label)}</title></head>` +
              `<body data-code="not_registered"><p>${escHtml(state.label)} is not registered with WrenDNS, or is turned off.</p></body></html>`,
          );
        }
        const form = new URLSearchParams(await readBody(req, 8192).catch(() => ''));
        const ticket = form.get('ticket') || '';
        if (ticket.length > 4096 || !JWS_RE.test(ticket)) {
          return send(
            res,
            400,
            pageHeaders({ frameAncestors: "'none'" }),
            `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${escHtml(state.label)}</title></head>` +
              `<body data-code="bad_request"><p>${escHtml(state.label)} could not read the request.</p></body></html>`,
          );
        }
        return send(
          res,
          200,
          pageHeaders({ frameAncestors: "'none'" }),
          `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${escHtml(state.label)}: signing in</title>` +
            `<script type="module" src="/assets/callback.js"></script></head>` +
            `<body data-ticket="${escHtml(ticket)}"><p id="status">signing in</p></body></html>`,
        );
      }

      if (ep === 'end' && method === 'POST') {
        if (!sameOriginWriteOk(req, selfOrigin)) {
          return sendJson(res, 403, { error: `${state.label} refused a request from another page.`, code: 'origin_refused' });
        }
        let body;
        try {
          body = JSON.parse(await readBody(req, 4096));
        } catch {
          return sendJson(res, 400, { error: `${state.label} could not read the request.`, code: 'bad_request' });
        }
        const out = state.endSession({ body, sessionCookie: cookies[SESSION_COOKIE] || null });
        if (out.status === 204) {
          const extra = out.clearSessionCookie ? { 'Set-Cookie': clearSessionCookieHeader() } : {};
          return send(res, 204, { 'Cache-Control': 'no-store', ...extra });
        }
        return sendJson(res, out.status, out.body);
      }

      return send(res, 404, { 'Content-Type': 'text/plain' }, 'not found');
    }

    // 2. Static assets (reference helper + stub scripts)
    if (method === 'GET' && path === '/assets/wrendns-companion.js') {
      return send(res, 200, { 'Content-Type': 'text/javascript; charset=utf-8', 'Cache-Control': 'no-store' }, helperSource);
    }
    if (method === 'GET' && path === '/assets/embed.js') {
      return send(res, 200, { 'Content-Type': 'text/javascript; charset=utf-8', 'Cache-Control': 'no-store' }, EMBED_JS);
    }
    if (method === 'GET' && path === '/assets/callback.js') {
      return send(res, 200, { 'Content-Type': 'text/javascript; charset=utf-8', 'Cache-Control': 'no-store' }, CALLBACK_JS);
    }
    if (method === 'GET' && path === '/assets/launch.js') {
      return send(res, 200, { 'Content-Type': 'text/javascript; charset=utf-8', 'Cache-Control': 'no-store' }, LAUNCH_JS);
    }
    if (method === 'GET' && path === '/assets/app.js') {
      return send(res, 200, { 'Content-Type': 'text/javascript; charset=utf-8', 'Cache-Control': 'no-store' }, APP_JS);
    }

    // 3. Local sign-in view & POST (always frame-ancestors 'none', §7.14.6 rule 5)
    if (path === '/login' && method === 'GET') {
      return send(
        res,
        200,
        pageHeaders({ frameAncestors: "'none'" }),
        `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${escHtml(state.label)} Sign in</title></head>` +
          `<body><h1>Local Sign In</h1></body></html>`,
      );
    }
    if (path === '/login' && method === 'POST') {
      let body = {};
      try {
        body = JSON.parse(await readBody(req, 4096));
      } catch {}
      if (cookies[SESSION_COOKIE]) state.sessions.delete(cookies[SESSION_COOKIE]);
      const { cookieVal, session } = state.createLocalSession({
        name: body.name || 'local-admin',
        role: body.role || 'admin',
      });
      return sendJson(
        res,
        200,
        { source: 'local', name: session.name, role: session.role },
        { 'Set-Cookie': sessionCookieHeader(cookieVal) },
      );
    }

    // 4. Application API routes (enforce WrenDNS-Embedded / WrenDNS-Sid & P1/P2 rules)
    if (path.startsWith('/api/')) {
      // On HTTPS, ONLY read __Host- session cookie; silently ignore any unprefixed cookie (§7.14.6).
      const session = isHttps ? state.getSessionByCookie(cookies[SESSION_COOKIE]) : null;
      const embedded = req.headers['wrendns-embedded'] === '1';
      const expectedSid = req.headers['wrendns-sid'];

      if (!session) {
        return sendJson(res, 401, { error: 'Not signed in.', code: 'unauthenticated' });
      }
      if (embedded) {
        if (session.source === 'local') {
          return sendJson(res, 409, { error: 'Browser holds a local session.', code: 'local_session' });
        }
        if (session.source === 'wrendns' && expectedSid && session.sid !== expectedSid) {
          return sendJson(res, 409, { error: 'Session changed in another tab.', code: 'session_changed' });
        }
      }

      if (path === '/api/local-password' && method === 'POST') {
        if (session.source === 'wrendns') {
          return sendJson(res, 403, { error: 'Local account only.', code: 'local_account_only' });
        }
        return sendJson(res, 200, { ok: true });
      }

      if (path === '/api/items' && method === 'GET') {
        return sendJson(res, 200, {
          items: [{ id: 'alrt_01', host: '192.0.2.50' }],
          actor: { name: session.name, source: session.source, sid: session.sid || null },
        });
      }

      if (path === '/api/destructive' && method === 'POST') {
        let body = {};
        try {
          body = JSON.parse(await readBody(req, 4096));
        } catch {
          return sendJson(res, 400, { error: 'Invalid request.', code: 'bad_request' });
        }
        const needAction = body.action || null;
        const need2fa = body.require_second_factor !== false;
        const su = session.stepUp;
        const now = state.nowSec();
        if (!su || su.used || now - su.at > stepUpWindowSec) {
          return sendJson(res, 403, { error: 'Fresh step-up required.', code: 'step_up_required' });
        }
        if (needAction && su.action !== needAction) {
          return sendJson(res, 403, { error: 'Step-up was for another action.', code: 'ticket_subject' });
        }
        if (need2fa && !su.amr.some((m) => m === 'otp' || m === 'mfa')) {
          return sendJson(res, 403, {
            error: 'This needs a second factor on your WrenDNS account.',
            code: 'no_second_factor',
          });
        }
        if (su.action) su.used = true;
        return sendJson(res, 200, { ok: true, action: su.action, amr: su.amr });
      }

      return sendJson(res, 404, { error: 'Not found.', code: 'not_found' });
    }

    // 5. Application document loads: Sec-Fetch-Dest: iframe with local session -> 303 to embed (§7.14.6 rule 6)
    if (method === 'GET' && isHttps) {
      const session = state.getSessionByCookie(cookies[SESSION_COOKIE]);
      if (req.headers['sec-fetch-dest'] === 'iframe' && session && session.source === 'local') {
        const target = checkRoute(path + url.search, selfOrigin) ? path + url.search : '/';
        return send(res, 303, {
          Location: `${WK}embed?route=${encodeURIComponent(target)}`,
          'Cache-Control': 'no-store',
        });
      }
      return send(
        res,
        200,
        pageHeaders({ allowFraming: true }),
        `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${escHtml(state.label)}</title>` +
          `<script type="module" src="/assets/app.js"></script></head>` +
          `<body><p id="route">${escHtml(path + url.search)}</p><p id="status">ready</p></body></html>`,
      );
    }

    return send(res, 404, { 'Content-Type': 'text/plain' }, 'not found');
  }

  const httpsServer = createHttps({ key: certs.keyPem, cert: certs.certPem }, (req, res) => {
    handleRequest(req, res, { isHttps: true }).catch((e) => {
      if (!res.headersSent) sendJson(res, 500, { error: e.message || 'Internal error.', code: 'internal' });
    });
  });

  await new Promise((resolve, reject) => {
    httpsServer.once('error', reject);
    httpsServer.listen(port, host, resolve);
  });
  const boundPort = httpsServer.address().port;
  if (!externalState && !stateOptions.origin) {
    state.origin = `https://${host}:${boundPort}`;
  }

  let httpServer = null;
  let boundPlainPort = null;
  if (plainPort !== null) {
    httpServer = createHttp((req, res) => {
      handleRequest(req, res, { isHttps: false }).catch((e) => {
        if (!res.headersSent) sendJson(res, 500, { error: e.message || 'Internal error.', code: 'internal' });
      });
    });
    await new Promise((resolve, reject) => {
      httpServer.once('error', reject);
      httpServer.listen(plainPort, host, resolve);
    });
    boundPlainPort = httpServer.address().port;
  }

  return {
    state,
    certs,
    port: boundPort,
    plainPort: boundPlainPort,
    get origin() {
      return state.origin;
    },
    url: `https://${host}:${boundPort}`,
    plainUrl: boundPlainPort ? `http://${host}:${boundPlainPort}` : null,
    get revokeCalls() {
      return revokeCalls;
    },
    async close() {
      await new Promise((r) => httpsServer.close(r));
      if (httpServer) await new Promise((r) => httpServer.close(r));
    },
  };
}
