// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.19, the gate; ADR-1121 points 5 to 7): a throwaway stub node and stub
// companion for the browser tests of docs/design/companion-plugins.md section 5. Nothing here is
// product code; it is never built into the node or the UI bundle.
//
//  - The stub node (HTTPS) answers as the shell would after T31.20 to T31.22: the UI headers with
//    the planned `frame-src` and `form-action`, COOP, the `__Host-wrendns_session` cookie, the
//    request gate of section 7.7 (Fetch Metadata, `Origin`, CORP, the duplicate-cookie rule with
//    its clearing, the 431 page), and handoff tickets (section 7.14.4).
//  - The stub companion (HTTPS) answers the contract's embed, launch, frame-origins, session,
//    pre-session, handoff and callback (sections 7.14.3 to 7.14.11) and the probe pages under /t/.
//  - A plain-HTTP listener of the node (origin H of section 5) for M9.
//  - A small proxy that sends every `*.example.test` name to this machine, so no hosts file is
//    touched; it also serves a PAC file and the test CA for a phone or a Mac (hand run).
//
// Names: the shell at pi-01.home.example.test, the companion at cmdb.home.example.test (same
// site, SS) and a sibling evil.home.example.test, all under the reserved `.test` domain; the
// cross-site shell (XS) is the node by `pi-01.local`, or by its LAN address in a hand run.

import { createServer as createHttps } from 'node:https';
import { createServer as createHttp, request as httpRequest } from 'node:http';
import { connect } from 'node:net';
import { readFileSync, existsSync } from 'node:fs';
import { dirname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { makeCerts } from './certs.mjs';
import { makeSigner, rand22 } from './ticket.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
export const DOMAIN = 'example.test';
export const HOME = 'home.example.test';
export const NODE_HOST = `pi-01.${HOME}`;
export const COMP_HOST = `cmdb.${HOME}`;
export const EVIL_HOST = `evil.${HOME}`;
const SESSION_NAMES = ['__Host-wrendns_session', 'wrendns_session', 'telltale_session'];
const MAX_HEADER_BYTES = 16 * 1024; // the node's limit (section 7.7); above it, the 431 page

// --- helpers ---------------------------------------------------------------------------------

function cookies(req) {
  // Every cookie pair in order, duplicates kept (a browser may send one name twice).
  const out = [];
  for (const part of (req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out.push([part.slice(0, i).trim(), part.slice(i + 1).trim()]);
  }
  return out;
}
const cookieMap = (req) => Object.fromEntries(cookies(req));

function headerBytes(req) {
  let n = 0;
  for (let i = 0; i < req.rawHeaders.length; i += 2) n += req.rawHeaders[i].length + req.rawHeaders[i + 1].length + 4;
  return n;
}

async function body(req, limit = 64 * 1024) {
  const chunks = [];
  let n = 0;
  for await (const c of req) {
    n += c.length;
    if (n > limit) throw new Error('body too large');
    chunks.push(c);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function send(res, status, headers, text) {
  res.writeHead(status, headers);
  res.end(text);
}
const json = (res, status, obj, extra = {}) =>
  send(res, status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...extra }, JSON.stringify(obj));
const err = (res, status, code, extra = {}) => json(res, status, { error: code, code }, extra);

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };
// The bench's own origins, served as a same-origin script (`/gate-origins.js`) that sets a frozen
// global, and loaded by every HTML page the stubs serve (except the M5 page, whose CSP allows two
// scripts only). The page scripts take the origins they may navigate to, frame or open from this
// global, not from the address bar, a message, a query string or text in the page.
let ORIGINS_JS = '';
function setOrigins(config) {
  const data = { origins: config.origins, launchOrigins: config.launchOrigins, frameOrigins: config.frameOrigins };
  ORIGINS_JS = `window.GATE_ORIGINS = Object.freeze(${JSON.stringify(data)});
`;
}
const ORIGINS_TAG = '<script src="/gate-origins.js"></script>';
const originsScript = (res) => send(res, 200, { 'Content-Type': TYPES['.js'], 'Cache-Control': 'no-store' }, ORIGINS_JS);
const withOrigins = (html) => {
  const s = String(html);
  return s.includes('<head>') ? s.replace('<head>', () => `<head>${ORIGINS_TAG}`) : ORIGINS_TAG + s;
};
function staticFile(root, path) {
  const p = normalize(join(root, path));
  if (!p.startsWith(root) || !existsSync(p)) return null;
  const ext = p.slice(p.lastIndexOf('.'));
  const data = readFileSync(p);
  return { type: TYPES[ext] || 'application/octet-stream', data: ext === '.html' && !p.endsWith('m5.html') ? Buffer.from(withOrigins(data.toString('utf8'))) : data };
}

// A delay asked for in a query string: the smallest fixed step that is not below the request, at
// most 20 000 ms (4 000 if the request is not a whole number). The value used is one of the
// constants, never the request itself.
const DELAY_STEPS = [0, 100, 250, 500, 1000, 2000, 4000, 5000, 8000, 10_000, 15_000, 20_000];
function delayMs(value) {
  const n = Number.parseInt(String(value ?? ''), 10);
  if (!Number.isFinite(n) || n < 0) return 4000;
  return DELAY_STEPS.find((d) => d >= n) ?? 20_000;
}

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

// --- the stubs -------------------------------------------------------------------------------

/**
 * @param {{portBase?: number, lan?: string|null, quiet?: boolean}} o
 *   `lan`: this machine's LAN IPv4 address for a hand run from another device (the cross-site
 *   shell is then that address, and every listener binds all addresses); without it, loopback.
 *   `lan` 127.0.0.1 keeps every listener on loopback, for a run through an SSH tunnel.
 */
export async function startStubs({ portBase = 18440, lan = null, quiet = false } = {}) {
  // The cross-site shell (XS): the node by a `.local` name on loopback, or by its LAN address in
  // a hand run. (Playwright's WebKit on Windows crashes on a navigation to 127.0.0.1 through the
  // proxy, so the automated run uses the `.local` name of section 5's XS.)
  // `lan` 127.0.0.1 is the tunnel run (the Mac reaches these ports through `ssh -R`): the
  // cross-site shell is then https://127.0.0.1, and every listener stays on loopback.
  const ip = lan || '127.0.0.1';
  const xsHost = lan || 'pi-01.local';
  const xsIsName = !lan;
  const bind = lan && lan !== '127.0.0.1' ? '0.0.0.0' : '127.0.0.1';
  const P = { proxy: portBase, node: portBase + 1, comp: portBase + 2, plain: portBase + 3 };
  const certs = makeCerts({
    domains: [DOMAIN, ...(xsIsName ? [xsHost] : [])],
    names: [NODE_HOST, COMP_HOST, EVIL_HOST, ...(xsIsName ? [xsHost] : [])],
    ips: [...new Set([ip, '127.0.0.1'])],
  });

  const O = {
    ss: `https://${NODE_HOST}:${P.node}`,
    xs: `https://${xsHost}:${P.node}`,
    comp: `https://${COMP_HOST}:${P.comp}`,
    evil: `https://${EVIL_HOST}:${P.comp}`,
    plain: `http://${ip}:${P.plain}`,
    // H by a name (M9): plain HTTP on the shell's name, reached through the proxy, so the browser
    // does not see loopback even when the stubs run on it (`--lan 127.0.0.1`, the tunnel run).
    plainName: `http://${NODE_HOST}:${P.plain}`,
  };
  const frameOrigins = [O.ss]; // same-site with the companion's name (section 7.14.2)
  const launchOrigins = [O.ss, O.xs]; // every HTTPS shell origin
  const config = {
    origins: O,
    ports: P,
    home: HOME,
    frameOrigins,
    launchOrigins,
    caDir: certs.dir,
    caSha256: certs.caSha256,
    lan,
  };
  setOrigins(config);

  const signer = makeSigner({ issuer: 'wrendns:reg:stubregistry0000000000', node: 'pi-01', companion: 'cmdb' });
  const logs = new Map(); // run -> [entries], both servers
  function log(run, entry) {
    if (!run || !/^[A-Za-z0-9_-]{1,40}$/.test(run)) return;
    if (!logs.has(run)) logs.set(run, []);
    const l = logs.get(run);
    if (l.length < 500) l.push({ at: Date.now(), ...entry });
  }
  const say = (...a) => quiet || console.log(...a);

  // BT-A3's resume state, keyed by the run, so a NEW tab can go on with the test. A tab that a
  // frame's link or form took away cannot always come back: Safari (macOS and the iOS simulator,
  // 2026-12-01) blocked every way back into that tab with "Navigation was blocked by
  // Cross-Origin-Opener-Policy", and a new tab has its own sessionStorage. The shell writes the
  // lines and the step reached (`/stub/a3-state`, same-origin only); the companion's a3-gone page
  // load marks the step that left (`gone`), so a step that took the tab away is known even if the
  // shell's last write was lost in the navigation. Bounded like the log: 64 runs (oldest dropped),
  // 16 KiB a state, 64 lines, 6 hours.
  const A3_STEPS = ['script', 'link', 'form', 'popup'];
  const A3_MAX_RUNS = 64;
  const A3_MAX_BYTES = 16 * 1024;
  const A3_MAX_LINES = 64;
  const A3_TTL_MS = 6 * 3600_000;
  const a3States = new Map(); // run -> {seq, lines, done, pending, gone, at}
  const validRun = (r) => typeof r === 'string' && /^[A-Za-z0-9_-]{1,40}$/.test(r);
  function a3Get(r) {
    const s = a3States.get(r);
    if (s && s.at + A3_TTL_MS < Date.now()) {
      a3States.delete(r);
      return null;
    }
    return s || null;
  }
  function a3Put(r, s) {
    a3States.delete(r);
    a3States.set(r, { ...s, at: Date.now() });
    while (a3States.size > A3_MAX_RUNS) a3States.delete(a3States.keys().next().value);
  }
  function a3MarkGone(r, via) {
    if (!validRun(r) || !A3_STEPS.includes(via)) return;
    const s = a3Get(r) || { seq: 0, lines: [], done: [], pending: null, gone: [] };
    if (!s.gone.includes(via)) a3Put(r, { ...s, gone: [...s.gone, via] });
  }
  const a3Public = (s) => (s ? { seq: s.seq, lines: s.lines, done: s.done, pending: s.pending, gone: s.gone } : null);

  // ===== the stub node ========================================================================
  const nodeSessions = new Map(); // value -> {user, csrf, sid, exp, authTime}
  const user = { id: 1, name: 'alice', role: 'admin' };
  const NODE_WWW = join(HERE, 'www', 'node');

  function uiHeaders(caseName) {
    // ui.rs's CSP with the planned companion additions (section 7.5 and 7.14.11): `frame-src` is
    // the exact list of enabled companion origins, `form-action` adds them beside 'self'.
    let frameSrc = O.comp;
    if (caseName === 'bt-a6') frameSrc = `${O.comp} ${O.evil}`; // widened only to test targetOrigin
    if (caseName === 'm-rows') frameSrc = `'self'`; // the stage 2 opaque frame, under the node origin
    const csp =
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
      `font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self' ${O.comp}; ` +
      `frame-ancestors 'none'; frame-src ${frameSrc}`;
    return {
      'Content-Security-Policy': csp,
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cache-Control': 'no-store',
    };
  }

  function clearingCookies(host, path) {
    // Section 7.14.6: expire each name host-only and for each parent domain down to the
    // registrable domain, for each prefix of the request path.
    const labels = host.split('.');
    const domains = [null];
    if (!/^[0-9.]+$/.test(host)) for (let i = 0; i <= labels.length - 2; i++) domains.push(labels.slice(i).join('.'));
    const segs = path.split('?')[0].split('/').filter(Boolean);
    const paths = ['/'];
    for (let i = 1; i <= segs.length; i++) paths.push('/' + segs.slice(0, i).join('/'));
    const out = ['__Host-wrendns_session=; Max-Age=0; Path=/; Secure'];
    for (const n of ['wrendns_session', 'telltale_session'])
      for (const d of domains)
        for (const p of paths) out.push(`${n}=; Max-Age=0; Path=${p}; Secure${d ? `; Domain=${d}` : ''}`);
    return out;
  }

  function sessionOf(req, https) {
    const all = cookies(req).filter(([n]) => SESSION_NAMES.includes(n));
    const accepted = https ? all.filter(([n]) => n === '__Host-wrendns_session') : all.filter(([n]) => n === 'wrendns_session');
    const s = accepted.length === 1 ? nodeSessions.get(accepted[0][1]) : null;
    return { all, session: s && s.exp > Date.now() ? s : null };
  }

  function page431(res) {
    send(
      res,
      431,
      { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'none'" },
      `<!doctype html><html lang="en"><meta charset="utf-8"><title>WrenDNS: too many cookies</title>
<h1>Too many cookies</h1><p id="msg431">A site under ${esc(HOME)} set too many cookies for this browser, so WrenDNS cannot read its sign-in.</p>
<p>To clear them: open the browser's settings, find the site data for ${esc(HOME)}, and remove it. Then sign in to WrenDNS again.</p></html>`,
    );
  }

  async function nodeHandler(req, res, https) {
    const url = new URL(req.url, `https://${req.headers.host || NODE_HOST}`);
    const run = url.searchParams.get('run');
    const path = url.pathname;
    if (path === '/gate-origins.js') return originsScript(res);
    const sfs = req.headers['sec-fetch-site'];
    const sfd = req.headers['sec-fetch-dest'];
    const sfm = req.headers['sec-fetch-mode'];
    const origin = req.headers.origin;
    const shellOrigins = https ? [O.ss, O.xs] : [O.plain, O.plainName];
    const { all, session } = sessionOf(req, https);
    const entry = {
      server: 'node',
      tag: url.searchParams.get('tag') || path,
      method: req.method,
      path,
      host: req.headers.host,
      secFetchSite: sfs ?? null,
      secFetchDest: sfd ?? null,
      secFetchMode: sfm ?? null,
      origin: origin ?? null,
      referer: req.headers.referer ?? null,
      sessionCookieNames: all.map(([n]) => n),
      hostSessionValues: all.filter(([n]) => n === '__Host-wrendns_session').map(([, v]) => (nodeSessions.has(v) ? 'real' : v)),
      authenticated: !!session,
      headerBytes: headerBytes(req),
    };
    // `code` is the refusal code of an error answer, so a test can tell which check refused.
    const finish = (status, code = null) => log(run, { ...entry, status, code });

    if (entry.headerBytes > MAX_HEADER_BYTES) {
      finish(431);
      return page431(res);
    }
    if (all.length > 1) {
      finish(400, 'duplicate_session_cookie');
      return err(res, 400, 'duplicate_session_cookie', { 'Set-Cookie': clearingCookies(url.hostname, path) });
    }

    // The request gate on /api/v1 and /mcp (section 7.7).
    if (path.startsWith('/api/v1/') || path === '/mcp') {
      const corp = { 'Cross-Origin-Resource-Policy': 'same-origin' };
      const navDoc = req.method === 'GET' && sfm === 'navigate' && sfd === 'document';
      if ((sfs === 'same-site' || sfs === 'cross-site') && !navDoc) {
        finish(403, 'cross_site_refused');
        return err(res, 403, 'cross_site_refused', corp);
      }
      if (['iframe', 'frame', 'object', 'embed'].includes(sfd)) {
        finish(403, 'cross_site_refused');
        return err(res, 403, 'cross_site_refused', corp);
      }
      if (req.method !== 'GET' && origin && !shellOrigins.includes(origin)) {
        finish(403, 'origin_refused');
        return err(res, 403, 'origin_refused', corp);
      }
      if (path === '/api/v1/me') {
        if (!session) {
          finish(401, 'unauthenticated');
          return err(res, 401, 'unauthenticated', corp);
        }
        finish(200);
        return json(res, 200, { name: session.user.name, role: session.user.role, csrf: session.csrf }, corp);
      }
      if (path === '/api/v1/stub-write' && req.method === 'POST') {
        if (!session) {
          finish(401, 'unauthenticated');
          return err(res, 401, 'unauthenticated', corp);
        }
        if (req.headers['x-csrf-token'] !== session.csrf) {
          finish(403, 'csrf');
          return err(res, 403, 'csrf', corp);
        }
        finish(200);
        return json(res, 200, { ok: true }, corp);
      }
      if (path === '/api/v1/companions/cmdb/ticket' && req.method === 'POST') {
        if (!session) {
          finish(401, 'unauthenticated');
          return err(res, 401, 'unauthenticated', corp);
        }
        if (req.headers['x-csrf-token'] !== session.csrf) {
          finish(403, 'csrf');
          return err(res, 403, 'csrf', corp);
        }
        if (sfs !== 'same-origin') {
          finish(403, 'cross_site_refused');
          return err(res, 403, 'cross_site_refused', corp);
        }
        if (!https) {
          finish(403, 'companion_needs_https');
          return err(res, 403, 'companion_needs_https', corp);
        }
        let b;
        try {
          b = JSON.parse(await body(req));
        } catch {
          finish(400, 'bad_request');
          return err(res, 400, 'bad_request', corp);
        }
        if (typeof b.nonce !== 'string' || !/^[A-Za-z0-9_-]{22}$/.test(b.nonce)) {
          finish(400, 'bad_nonce');
          return err(res, 400, 'bad_nonce', corp);
        }
        const exp = Math.floor(session.exp / 1000);
        const { ticket } = signer.issue({
          user: { ...session.user, authTime: session.authTime },
          sid: session.sid,
          sessionExp: exp,
          nonce: b.nonce,
          purpose: b.purpose === 'step_up' ? 'step_up' : 'signin',
          amr: ['pwd'],
        });
        finish(200);
        return json(res, 200, { ticket, sid: session.sid, expires_at: Math.floor(Date.now() / 1000) + 60, session_exp: exp }, corp);
      }
      finish(404, 'not_found');
      return err(res, 404, 'not_found', corp);
    }

    if (path === '/stub-login' && req.method === 'POST') {
      // Same-origin form only (the gate's rules, for a write).
      if (sfs && sfs !== 'same-origin') {
        finish(403, 'cross_site_refused');
        return err(res, 403, 'cross_site_refused');
      }
      const form = new URLSearchParams(await body(req));
      const next = form.get('next') || '/';
      const value = randomBytes(24).toString('base64url');
      nodeSessions.set(value, {
        user,
        csrf: randomBytes(16).toString('base64url'),
        sid: rand22(),
        exp: Date.now() + 8 * 3600_000,
        authTime: Math.floor(Date.now() / 1000),
      });
      const cookie = https
        ? `__Host-wrendns_session=${value}; Path=/; Secure; HttpOnly; SameSite=Strict`
        : `wrendns_session=${value}; Path=/; HttpOnly; SameSite=Strict`;
      finish(303);
      return send(res, 303, { 'Set-Cookie': cookie, Location: next.startsWith('/') && !next.startsWith('//') ? next : '/' }, '');
    }
    if (path === '/stub/config') return json(res, 200, config);
    if (path === '/stub/log') {
      if (sfs && sfs !== 'same-origin') return err(res, 403, 'cross_site_refused');
      return json(res, 200, logs.get(run) || []);
    }
    if (path === '/stub/a3-state') {
      // Same-origin only: a read needs Sec-Fetch-Site same-origin (or none), a write also the
      // shell's own Origin.
      if (sfs && sfs !== 'same-origin') return err(res, 403, 'cross_site_refused');
      if (!validRun(run)) return err(res, 400, 'bad_run');
      if (req.method === 'GET') return json(res, 200, a3Public(a3Get(run)));
      if (req.method !== 'POST') return err(res, 405, 'method_not_allowed');
      if (!shellOrigins.includes(origin)) return err(res, 403, 'origin_refused');
      let b;
      try {
        b = JSON.parse(await body(req, A3_MAX_BYTES));
      } catch {
        return err(res, 400, 'bad_request');
      }
      const old = a3Get(run);
      if (!b || !Number.isInteger(b.seq) || b.seq < 0) return err(res, 400, 'bad_request');
      if (old && old.seq >= b.seq) return json(res, 200, { ok: false, stale: true });
      if (b.clear === true) {
        a3Put(run, { seq: b.seq, lines: [], done: [], pending: null, gone: [] });
        return json(res, 200, { ok: true });
      }
      const okLines = Array.isArray(b.lines) && b.lines.length <= A3_MAX_LINES && b.lines.every((l) => Array.isArray(l) && l.length === 4 && typeof l[0] === 'string' && l[0].length <= 100);
      const okDone = Array.isArray(b.done) && b.done.every((v) => A3_STEPS.includes(v));
      const okPending = b.pending === null || A3_STEPS.includes(b.pending);
      if (!okLines || !okDone || !okPending) return err(res, 400, 'bad_request');
      a3Put(run, { seq: b.seq, lines: b.lines, done: [...new Set(b.done)], pending: b.pending, gone: old ? old.gone : [] });
      return json(res, 200, { ok: true });
    }
    if (path === '/stub/ping') {
      finish(200);
      return send(res, 200, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' }, 'pong');
    }

    // M rows (BT26): the stage 2 opaque frame, served under /c/ with the CSP sandbox header.
    if (path.startsWith('/c/m/')) {
      const name = path.slice('/c/m/'.length);
      if (name === 'slow') {
        const ms = delayMs(url.searchParams.get('ms'));
        finish(200);
        return setTimeout(() => send(res, 200, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' }, 'slow'), ms);
      }
      if (name === 'data.json') {
        finish(200);
        return json(res, 200, { ok: true });
      }
      const f = staticFile(join(NODE_WWW, 'm'), name);
      if (!f) return send(res, 404, {}, 'not found');
      finish(200);
      const flags = `allow-scripts allow-forms allow-popups allow-downloads${name === 'm7.html' ? ' allow-popups-to-escape-sandbox' : ''}`;
      const sandbox = name === 'top-nosandbox.html' ? {} : { 'Content-Security-Policy': `sandbox ${flags}${name === 'm4.html' ? "; connect-src 'self'" : ''}` };
      // Section 8.6: every answer under /c/ starts with `Referrer-Policy: no-referrer`.
      return send(res, 200, { 'Content-Type': f.type, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', ...sandbox }, f.data);
    }
    if (path === '/assets/redirect-to-c.js') {
      finish(302);
      return send(res, 302, { Location: '/c/m/m5.js' }, '');
    }
    if (path === '/m5.html') {
      const f = staticFile(NODE_WWW, 'm5.html');
      finish(200);
      return send(res, 200, { 'Content-Type': f.type, 'Cache-Control': 'no-store', 'Content-Security-Policy': `script-src ${https ? O.ss : O.plain}/assets/ ${https ? O.ss : O.plain}/m5-page.js` }, f.data);
    }
    if (path === '/m9/set') {
      finish(200);
      return send(res, 200, { 'Set-Cookie': '__Host-m9=1; Path=/; Secure', 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' }, 'set');
    }
    if (path === '/m9/echo') {
      finish(200);
      return json(res, 200, { cookies: Object.keys(cookieMap(req)), secFetchSite: sfs ?? null, secFetchDest: sfd ?? null });
    }

    // UI documents and their files.
    const file = path === '/' ? 'shell.html' : path.slice(1);
    const f = staticFile(NODE_WWW, file);
    if (!f || file.startsWith('m/')) {
      finish(404);
      return send(res, 404, { 'Content-Type': 'text/plain' }, 'not found');
    }
    finish(200);
    return send(res, 200, { 'Content-Type': f.type, ...uiHeaders(url.searchParams.get('case')) }, f.data);
  }

  // ===== the stub companion ===================================================================
  const COMP_WWW = join(HERE, 'www', 'companion');
  const WK = '/.well-known/wrendns-companion/v1/';
  const pre = new Map(); // nonce -> {binding, purpose, mode, return, route, exp}
  const compSessions = new Map(); // value -> {name, sid, role, exp}

  const testAncestors = [O.ss, O.xs].join(' ');
  function compHeaders(ancestors, extraCsp = '') {
    return {
      'Content-Security-Policy':
        `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; ` +
        `connect-src 'self' ${O.ss} ${O.xs}; frame-src ${O.ss}; frame-ancestors ${ancestors}${extraCsp}`,
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
    };
  }

  function sameOrigin(req, self) {
    const o = req.headers.origin;
    const s = req.headers['sec-fetch-site'];
    return o === self && (!s || s === 'same-origin');
  }

  function checkRoute(route) {
    if (typeof route !== 'string' || !route.startsWith('/') || route.startsWith('//')) return false;
    if (/[\\\u0000-\u001f]/.test(route)) return false;
    let u;
    try {
      u = new URL(route, O.comp);
    } catch {
      return false;
    }
    if (u.origin !== O.comp) return false;
    let p;
    try {
      p = decodeURIComponent(u.pathname).toLowerCase();
    } catch {
      return false;
    }
    return !p.startsWith('/.well-known/wrendns-companion/');
  }

  async function compHandler(req, res) {
    const host = (req.headers.host || '').split(':')[0];
    const self = host === EVIL_HOST ? O.evil : O.comp;
    const url = new URL(req.url, self);
    const run = url.searchParams.get('run');
    const path = url.pathname;
    if (path === '/gate-origins.js') return originsScript(res);
    const c = cookieMap(req);
    const entry = {
      server: host === EVIL_HOST ? 'evil' : 'companion',
      tag: url.searchParams.get('tag') || path,
      method: req.method,
      path,
      secFetchSite: req.headers['sec-fetch-site'] ?? null,
      secFetchDest: req.headers['sec-fetch-dest'] ?? null,
      secFetchMode: req.headers['sec-fetch-mode'] ?? null,
      origin: req.headers.origin ?? null,
      referer: req.headers.referer ?? null,
      cookies: Object.fromEntries(Object.entries(c).filter(([n]) => n.startsWith('__Host-cmdb_') || n === '__Host-wrendns_companion_pre')),
    };
    log(run, entry);

    if (host === EVIL_HOST) {
      if (path === '/t/a6-evil.html' || path === '/t/t.js' || path === '/t/gate.css') {
        const f = path === '/t/a6-evil.html' ? { type: TYPES['.html'], data: Buffer.from(testPage('a6-evil')) } : staticFile(COMP_WWW, path.slice(1));
        return send(res, 200, { 'Content-Type': f.type, ...compHeaders(O.ss) }, f.data);
      }
      if (path === '/t/log') return json(res, 200, logs.get(run) || []);
      if (path === '/t/config') return json(res, 200, { ...config, nodeOrigin: O.ss });
      return send(res, 404, {}, 'not found');
    }

    // The contract's endpoints (section 7.14.3); 404 for a path that is not literal.
    if (req.url.startsWith(WK) || path.startsWith(WK)) {
      if (/%2e|%2f/i.test(req.url.split('?')[0])) return send(res, 404, {}, 'not found');
      const ep = path.slice(WK.length);
      if (ep === 'frame-origins') return json(res, 200, { frame_origins: frameOrigins }, { 'Cache-Control': 'max-age=60' });
      if (ep === 'embed' || ep === 'launch') {
        const f = staticFile(COMP_WWW, `${ep}.html`);
        // The embed entry may be framed only by the registered shells; launch never.
        const anc = ep === 'embed' ? frameOrigins.join(' ') : "'none'";
        return send(res, 200, { 'Content-Type': f.type, ...compHeaders(anc), 'Referrer-Policy': 'no-referrer' }, f.data);
      }
      if (ep === 'session') {
        const s = compSessions.get(c['__Host-cmdb_session']);
        return json(res, 200, s ? { companion_id: 'cmdb', label: 'CMDB', source: 'wrendns', name: s.name, sid: s.sid, role: s.role } : { companion_id: 'cmdb', label: 'CMDB', source: 'none' });
      }
      if (ep === 'pre-session' && req.method === 'POST') {
        if (!sameOrigin(req, O.comp)) return err(res, 403, 'origin_refused');
        let b;
        try {
          b = JSON.parse(await body(req));
        } catch {
          return err(res, 400, 'bad_request');
        }
        if (!['signin', 'step_up'].includes(b.purpose) || !['frame', 'tab'].includes(b.mode)) return err(res, 400, 'bad_request');
        if (b.mode === 'tab' && !launchOrigins.includes(b.return)) return err(res, 400, 'bad_return');
        if (b.mode === 'tab' && !checkRoute(b.route)) return err(res, 400, 'bad_route');
        const binding = c['__Host-wrendns_companion_pre'] || randomBytes(32).toString('base64url');
        const nonce = rand22();
        const life = b.mode === 'frame' ? 120 : 600;
        pre.set(nonce, { binding, purpose: b.purpose, mode: b.mode, return: b.return, route: b.route, exp: Date.now() + life * 1000 });
        return json(
          res,
          200,
          { nonce, expires_in: life, companion_id: 'cmdb', label: 'CMDB', session: { source: 'none' } },
          { 'Set-Cookie': `__Host-wrendns_companion_pre=${binding}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=1800` },
        );
      }
      if (ep === 'handoff' && req.method === 'POST') {
        if (!sameOrigin(req, O.comp)) return err(res, 403, 'origin_refused');
        let b;
        try {
          b = JSON.parse(await body(req));
        } catch {
          return err(res, 400, 'bad_request');
        }
        const binding = c['__Host-wrendns_companion_pre'];
        let found = null;
        const r = signer.check(b.ticket, (nonce, purpose) => {
          const p = pre.get(nonce);
          if (!p || !binding || p.binding !== binding) return 'ticket_nonce';
          pre.delete(nonce);
          if (p.exp < Date.now()) return 'presession_expired';
          if (p.purpose !== purpose) return 'ticket_nonce';
          found = p;
          return null;
        });
        const stub = { pre_session_cookie_sent: !!binding };
        if (r.code) {
          const status = { ticket_invalid: 400, ticket_tenant: 403, ticket_subject: 403 }[r.code] || 401;
          return json(res, status, { error: r.code, code: r.code, stub });
        }
        const value = randomBytes(24).toString('base64url');
        const exp = Math.min(r.claims.session_exp * 1000, Date.now() + 12 * 3600_000);
        compSessions.set(value, { name: r.claims.name, sid: r.claims.sid, role: r.claims.role, exp });
        return json(
          res,
          200,
          {
            source: 'wrendns',
            name: r.claims.name,
            sid: r.claims.sid,
            role: r.claims.role,
            expires_at: new Date(exp).toISOString(),
            ...(found.mode === 'tab' ? { route: found.route, return: found.return } : {}),
            stub,
          },
          { 'Set-Cookie': `__Host-cmdb_session=${value}; Path=/; Secure; HttpOnly; SameSite=Strict` },
        );
      }
      if (ep === 'callback' && req.method === 'POST') {
        const o = req.headers.origin ?? '(absent)';
        const form = new URLSearchParams(await body(req, 8192).catch(() => ''));
        const t = form.get('ticket') || '';
        const okOrigin = launchOrigins.includes(o);
        const okTicket = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(t) && t.length <= 4096;
        const status = !okOrigin ? 403 : !okTicket ? 400 : 200;
        const code = !okOrigin ? 'origin_refused' : !okTicket ? 'bad_request' : '';
        return send(
          res,
          status,
          {
            'Content-Type': 'text/html; charset=utf-8',
            'Cache-Control': 'no-store',
            'Referrer-Policy': 'no-referrer',
            'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'",
          },
          `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>CMDB: signing in</title>
<link rel="stylesheet" href="/t/gate.css"><script src="/c/callback.js" defer></script></head>
<body data-origin-seen="${esc(o)}" data-code="${esc(code)}" data-stub="${esc(form.get('stub') === 'nometa' ? 'nometa' : '')}"data-launch-origins="${esc(launchOrigins.join(' '))}"${status === 200 ? ` data-ticket="${esc(t)}"` : ''}>
<h1>CMDB callback (stub companion)</h1><p id="status">working</p><ol id="checks"></ol><p id="next"></p></body></html>`,
        );
      }
      if (ep === 'manifest') return json(res, 200, { schema: 'wrendns.companion.manifest/1', contract: 1, id: 'cmdb', name: 'CMDB', version: 'stub', publisher: 'stub', pages: [{ id: 'home', label: 'Home', path: '/' }] });
      if (ep === 'health') return json(res, 200, { status: 'ok', time: new Date().toISOString() });
      return send(res, 404, {}, 'not found');
    }

    // Test pages and their helpers.
    if (path === '/t/config') return json(res, 200, { ...config, nodeOrigin: O.ss });
    if (path === '/t/log') return json(res, 200, logs.get(run) || []);
    if (path === '/t/echo') return json(res, 200, { cookies: entry.cookies, secFetchSite: entry.secFetchSite, secFetchDest: entry.secFetchDest });
    if (path === '/t/report' && req.method === 'POST') {
      if (!sameOrigin(req, O.comp)) return err(res, 403, 'origin_refused');
      let b;
      try {
        b = JSON.parse(await body(req));
      } catch {
        return err(res, 400, 'bad_request');
      }
      log(run, { server: 'companion', tag: 'report', report: b });
      return json(res, 200, { ok: true });
    }
    if (path === '/t/slow') {
      const ms = delayMs(url.searchParams.get('ms'));
      return setTimeout(() => send(res, 200, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' }, 'slow'), ms);
    }
    if (path === '/t/plant' && req.method === 'POST') {
      // A hostile companion plants node cookie names for the shared domain (BT-A7, BT-A12).
      if (!sameOrigin(req, O.comp)) return err(res, 403, 'origin_refused');
      const which = url.searchParams.get('which');
      const set =
        which === 'a12'
          ? [
              `wrendns_session=planted-a12-1; Domain=${HOME}; Path=/; Secure`,
              `wrendns_session=planted-a12-2; Domain=${DOMAIN}; Path=/api; Secure`,
              `telltale_session=planted-a12-3; Domain=${HOME}; Path=/api/v1; Secure`,
            ]
          : [
              `wrendns_session=planted-hdr-${run}; Domain=${HOME}; Path=/; Secure; SameSite=Lax`,
              `__Host-wrendns_session=planted-hdrhost-${run}; Domain=${HOME}; Path=/; Secure`,
            ];
      return json(res, 200, { ok: true }, { 'Set-Cookie': set });
    }
    if (path === '/t/sessionless') {
      // Clears the companion's own session (between runs).
      return json(res, 200, { ok: true }, { 'Set-Cookie': ['__Host-cmdb_session=; Max-Age=0; Path=/; Secure', '__Host-cmdb_a1=; Max-Age=0; Path=/; Secure'] });
    }
    const m = /^\/t\/([a-z0-9-]+)\.html$/.exec(path);
    if (m) {
      const name = m[1];
      // The step that took BT-A3's shell tab away (or opened this page in a new tab): kept for
      // the run's resume state; the shell ignores a step it already finished.
      if (name === 'a3-gone') a3MarkGone(run, url.searchParams.get('via') || url.searchParams.get('from'));
      const headers = compHeaders(name === 'a5' ? frameOrigins.join(' ') : testAncestors);
      if (name === 'a1-set') headers['Set-Cookie'] = `__Host-cmdb_a1=${run}; Path=/; Secure; HttpOnly; SameSite=Strict`;
      return send(res, 200, { 'Content-Type': TYPES['.html'], ...headers }, testPage(name));
    }
    if (path.startsWith('/t/a2-moved/')) return send(res, 200, { 'Content-Type': TYPES['.html'], ...compHeaders(testAncestors) }, testPage('a2-moved'));
    const f = staticFile(COMP_WWW, path.slice(1));
    if (f && (path.startsWith('/t/') || path.startsWith('/c/'))) return send(res, 200, { 'Content-Type': f.type, ...compHeaders(testAncestors) }, f.data);
    return send(res, 404, { 'Content-Type': 'text/plain' }, 'not found');
  }

  function testPage(name) {
    return `<!doctype html><html lang="en"><head>${ORIGINS_TAG}<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>CMDB test page ${name}</title>
<link rel="stylesheet" href="/t/gate.css"><script src="/t/t.js" defer></script></head>
<body data-case="${name}"><h1>CMDB (stub companion): ${name}</h1><p id="status">working</p><div id="ui"></div><ol id="checks"></ol></body></html>`;
  }

  // ===== listeners ============================================================================
  const tls = { key: certs.keyPem, cert: certs.certPem, maxHeaderSize: 256 * 1024 };
  const wrap = (h, ...a) => (req, res) =>
    h(req, res, ...a).catch((e) => {
      if (!res.headersSent) send(res, 500, { 'Content-Type': 'text/plain' }, `stub error: ${e.message}`);
    });
  const nodeSrv = createHttps(tls, wrap(nodeHandler, true));
  const compSrv = createHttps(tls, wrap(compHandler));
  const plainSrv = createHttp({ maxHeaderSize: 256 * 1024 }, wrap(nodeHandler, false));

  // The proxy: CONNECT for the stub names (and the cross-site address) on the stub ports only;
  // plain GET for the PAC file and the CA. It forwards nothing else, so it is no open proxy.
  const stubPorts = new Set([P.node, P.comp, P.plain]);
  const proxyHosts = new Set([NODE_HOST, COMP_HOST, EVIL_HOST, xsHost, ip, '127.0.0.1']);
  const pac = `function FindProxyForURL(url, host) {
  if (dnsDomainIs(host, ".${DOMAIN}")) return "PROXY ${ip}:${P.proxy}";
  return "DIRECT";
}\n`;
  const proxySrv = createHttp((req, res) => {
    if (req.url === '/proxy.pac') return send(res, 200, { 'Content-Type': 'application/x-ns-proxy-autoconfig', 'Cache-Control': 'no-store' }, pac);
    if (req.url === '/ca.cer') return send(res, 200, { 'Content-Type': 'application/x-x509-ca-cert', 'Content-Disposition': 'attachment; filename="wrendns-gate-test-ca.cer"', 'Cache-Control': 'no-store' }, certs.caDer);
    if (req.url === '/') {
      return send(
        res,
        200,
        { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' },
        `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Companion gate stubs</title>
<h1>Companion gate stubs</h1><ol><li><a href="/ca.cer">Test CA</a> (SHA-256 ${esc(certs.caSha256)})</li><li>Proxy: automatic, <code>http://${esc(ip)}:${P.proxy}/proxy.pac</code></li>
<li>Then open <a href="${O.ss}/">${O.ss}/</a></li></ol>`,
      );
    }
    // Absolute-form plain HTTP, for the H origin through a proxy (allowed targets only).
    let u;
    try {
      u = new URL(req.url);
    } catch {
      return send(res, 400, {}, 'bad request');
    }
    if (u.protocol !== 'http:' || !proxyHosts.has(u.hostname) || Number(u.port) !== P.plain) return send(res, 403, {}, 'not a stub target');
    const up = httpRequest({ host: '127.0.0.1', port: P.plain, path: u.pathname + u.search, method: req.method, headers: req.headers }, (r) => {
      res.writeHead(r.statusCode, r.headers);
      r.pipe(res);
    });
    up.on('error', () => send(res, 502, {}, 'bad gateway'));
    req.pipe(up);
  });
  proxySrv.on('connect', (req, sock, head) => {
    const [h, p] = req.url.split(':');
    if (!proxyHosts.has(h) || !stubPorts.has(Number(p))) {
      sock.end('HTTP/1.1 403 Forbidden\r\n\r\n');
      return;
    }
    const up = connect(Number(p), '127.0.0.1', () => {
      sock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) up.write(head);
      up.pipe(sock);
      sock.pipe(up);
    });
    up.on('error', () => sock.destroy());
    sock.on('error', () => up.destroy());
  });

  const listen = (srv, port) => new Promise((ok, no) => srv.once('error', no).listen(port, bind, ok));
  await Promise.all([listen(proxySrv, P.proxy), listen(nodeSrv, P.node), listen(compSrv, P.comp), listen(plainSrv, P.plain)]);
  say(`companion gate stubs: shell ${O.ss}  cross-site shell ${O.xs}  companion ${O.comp}  plain ${O.plain}  proxy http://${ip}:${P.proxy}`);
  say(`test CA (public certificate only): ${join(certs.dir, 'ca.cer')}  SHA-256 ${certs.caSha256}`);

  const sockets = new Set();
  for (const s of [proxySrv, nodeSrv, compSrv, plainSrv]) {
    s.on('connection', (c) => {
      sockets.add(c);
      c.on('close', () => sockets.delete(c));
    });
  }
  return {
    config,
    close: () =>
      new Promise((ok) => {
        for (const c of sockets) c.destroy();
        let n = 4;
        for (const s of [proxySrv, nodeSrv, compSrv, plainSrv]) s.close(() => --n === 0 && ok());
      }),
  };
}
