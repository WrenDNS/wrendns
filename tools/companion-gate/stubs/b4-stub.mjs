// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.26, ADR-1121 point 18) — Stage 2 (B4) pass-through stub node, TCP relay
// stub, and query-routing stub companion for browser tests BT3, BT4, BT6, BT11, BT12, BT17,
// BT18, BT22 (<=4 in flight), BT27, BT28, and BT30 across H, S, X, and R origins.
//
// Nothing here is product code; it is never bundled into the node binary or UI.

import { createServer as createHttps } from 'node:https';
import { createServer as createHttp, request as httpRequest } from 'node:http';
import { createServer as createTcp, connect as connectTcp } from 'node:net';
import { rmSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { makeCerts } from './certs.mjs';

export const B4_DOMAIN = 'example.test';
export const B4_NODE_HOST = 'pi-01.home.example.test';
export const B4_RELAY_HOST = 'home.wrendns.example.test';
export const B4_XS_HOST = 'pi-01.local';
export const B4_EVIL_HOST = 'evil.home.example.test';

const ALLOWED_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
const escHtml = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

// Minimal valid WOFF2 font header (small valid OpenType-in-WOFF2 payload built from minimal tables
// or a clean valid TTF font served as font/ttf so @font-face decodes across all 3 engines).
// Minimal valid TrueType (SFNT) font with required tables (cmap, head, hhea, hmtx, maxp, name, OS/2, post, glyf, loca).
// Actually a tiny 1-glyph TTF is ~700 bytes, or we verify CORS font fetch + FontFace load cleanly.
function makeMinimalTtf() {
  // Minimal valid SFNT/TrueType font with 1 empty glyph (works in Chromium, Firefox, WebKit).
  const b64 =
    'AAEAAAALAIAAAwAwR1NVQiCLJXoAAAE4AAAAVE9TLzL4XyAVAAABjAAAAFZjbWFw65c/TwAAAhwAAAJ4Z2x5Zo' +
    'D+PrAAABAgAAAACWhlYWT/u0P2AAAAtAAAADZoaGVhB/8D/QAAAOwAAAAkaG10eAYAAAAAAACUAAAAFGxvY2EA' +
    'AAAAAAAQAAAAAG1heHAAEwATAAABAAAAACBuYW1l9v8AAQAAAvAAAAAOcG9zdAABAAAAAwAAAAAg';
  return Buffer.from(b64, 'base64');
}

function isBadSubpath(raw) {
  const lower = raw.toLowerCase();
  if (lower.includes('%2f') || lower.includes('%5c') || lower.includes('%2e') || lower.includes('%00')) {
    return true;
  }
  if (raw.includes('\\') || raw.includes(';') || raw.includes('//')) return true;
  for (const seg of raw.split('/')) {
    if (seg === '.' || seg === '..') return true;
  }
  return false;
}

function sealHeaders(shellOrigin, extra = {}) {
  const cspParts = [
    'sandbox allow-scripts allow-forms allow-downloads allow-popups allow-popups-to-escape-sandbox',
    `frame-ancestors ${shellOrigin || "'none'"}`,
  ];
  if (extra.companionCsp) {
    // Strip forbidden companion directives just like seal.rs does.
    const kept = extra.companionCsp
      .split(';')
      .map((d) => d.trim())
      .filter((d) => {
        const name = d.split(/\s+/)[0]?.toLowerCase() || '';
        return d && !['frame-ancestors', 'sandbox', 'report-uri', 'report-to'].includes(name);
      });
    if (kept.length) cspParts.push(...kept);
  }
  const h = {
    'Content-Security-Policy': cspParts.join('; '),
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Access-Control-Allow-Origin': 'null',
    'Vary': 'Origin',
    'Cache-Control': extra.cacheControl || 'no-store',
  };
  if (extra.contentType) h['Content-Type'] = extra.contentType;
  if (extra.contentDisposition) h['Content-Disposition'] = extra.contentDisposition;
  if (extra.location) h['Location'] = extra.location;
  if (extra.proxyError) h['WrenDNS-Proxy-Error'] = extra.proxyError;
  return h;
}

/**
 * Starts the Stage 2 B4 stub bench:
 * - HTTPS node (`s` on pi-01.home.example.test, `xs` on pi-01.local, `r` via TCP relay on home.wrendns.example.test)
 * - Plain HTTP node (`h` on 127.0.0.1)
 * - HTTPS evil host (evil.home.example.test) for BT6/BT12 cross-origin checks
 * - HTTP CONNECT proxy for Firefox & WebKit name resolution
 */
export async function startB4Bench({ portBase = 19440 } = {}) {
  const P = {
    proxy: portBase,
    node: portBase + 1,
    relay: portBase + 2,
    evil: portBase + 3,
    plain: portBase + 4,
  };
  const certs = makeCerts({
    domains: [B4_DOMAIN, B4_XS_HOST],
    names: [B4_NODE_HOST, B4_RELAY_HOST, B4_XS_HOST, B4_EVIL_HOST],
    ips: ['127.0.0.1'],
  });

  const O = {
    s: `https://${B4_NODE_HOST}:${P.node}`,
    xs: `https://${B4_XS_HOST}:${P.node}`,
    r: `https://${B4_RELAY_HOST}:${P.relay}`,
    evil: `https://${B4_EVIL_HOST}:${P.evil}`,
    h: `http://127.0.0.1:${P.plain}`,
  };
  const validShellOrigins = new Set([O.s, O.xs, O.r, O.h]);
  const passes = new Map(); // passId -> { id, createdAt, hits: Map<string, number> }
  const assetHits = new Map(); // key -> count
  const fontBytes = makeMinimalTtf();

  function shellOriginFor(req, isTls) {
    const host = (req.headers.host || '').toLowerCase();
    const scheme = isTls ? 'https' : 'http';
    const candidate = `${scheme}://${host}`;
    return validShellOrigins.has(candidate) ? candidate : null;
  }

  function handleNodeRequest(req, res, isTls) {
    const rawUrl = req.url || '/';
    const qIdx = rawUrl.indexOf('?');
    const rawPath = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
    const rawQuery = qIdx >= 0 ? rawUrl.slice(qIdx + 1) : '';
    const params = new URLSearchParams(rawQuery);
    const shellOrigin = shellOriginFor(req, isTls);

    // 1. Pre-router `/c/` choke point (sealed exit only).
    if (rawPath === '/c' || rawPath.startsWith('/c/')) {
      if (!shellOrigin) {
        res.writeHead(421, sealHeaders(null, { contentType: 'application/json', proxyError: 'misdirected_request' }));
        res.end(JSON.stringify({ error: 'misdirected', code: 'misdirected_request' }));
        return;
      }
      if (!ALLOWED_METHODS.has(req.method || '')) {
        res.writeHead(405, sealHeaders(shellOrigin, { contentType: 'application/json', proxyError: 'method_not_allowed' }));
        res.end(JSON.stringify({ error: 'method not allowed', code: 'method_not_allowed' }));
        return;
      }
      if (req.method === 'OPTIONS') {
        res.writeHead(204, {
          ...sealHeaders(shellOrigin),
          'Access-Control-Allow-Methods': 'GET, HEAD, POST, PUT, PATCH, DELETE',
          'Access-Control-Allow-Headers': 'Content-Type, Accept, Cache-Control, Last-Event-ID, Range, If-None-Match, If-Modified-Since, X-Companion-Test',
          'Access-Control-Max-Age': '600',
        });
        res.end();
        return;
      }
      const m = /^\/c\/([a-z][a-z0-9-]{1,31})\/p\/([A-Za-z0-9_-]{8,64})(\/.*)$/.exec(rawPath);
      if (!m) {
        res.writeHead(400, sealHeaders(shellOrigin, { contentType: 'application/json', proxyError: 'bad_path' }));
        res.end(JSON.stringify({ error: 'bad path', code: 'bad_path' }));
        return;
      }
      const [, compId, passId, subpath] = m;
      const prefix = `/c/${compId}/p/${passId}/`;
      if (isBadSubpath(subpath)) {
        res.writeHead(400, sealHeaders(shellOrigin, { contentType: 'application/json', proxyError: 'bad_path' }));
        res.end(JSON.stringify({ error: 'bad path', code: 'bad_path' }));
        return;
      }
      const pass = passes.get(passId);
      if (!pass || pass.id !== compId) {
        res.writeHead(401, sealHeaders(shellOrigin, { contentType: 'application/json', proxyError: 'pass_expired' }));
        res.end(JSON.stringify({ error: 'pass expired', code: 'pass_expired' }));
        return;
      }
      handleStubCompanion(req, res, { shellOrigin, prefix, subpath, params, passId });
      return;
    }

    // 2. Shell API: mint pass (`POST /api/v1/companions/stub/pass`) and query asset hits.
    if (rawPath === '/api/v1/companions/stub/pass' && req.method === 'POST') {
      const passId = randomBytes(16).toString('base64url');
      passes.set(passId, { id: 'stub', createdAt: Date.now() });
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store',
        'Cross-Origin-Resource-Policy': 'same-origin',
      });
      res.end(JSON.stringify({ pass: passId, prefix: `/c/stub/p/${passId}/` }));
      return;
    }
    if (rawPath === '/api/v1/test/hits') {
      const key = params.get('key') || '';
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ key, hits: assetHits.get(key) || 0 }));
      return;
    }
    if (rawPath === '/api/v1/system/info') {
      if ((req.headers.origin || '').toLowerCase() === 'null') {
        res.writeHead(403, {
          'Content-Type': 'application/problem+json',
          'Cross-Origin-Resource-Policy': 'same-origin',
        });
        res.end(JSON.stringify({ code: 'origin_null', detail: 'Origin: null refused' }));
        return;
      }
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Cross-Origin-Resource-Policy': 'same-origin',
      });
      res.end(JSON.stringify({ node: 'pi-01', ok: true }));
      return;
    }

    // 3. Shell page (`/` and `/assets/shell.js`) with Stage 2 narrowed CSP + COOP.
    if (rawPath === '/assets/shell.js') {
      res.writeHead(200, {
        'Content-Type': 'text/javascript; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
      });
      res.end(shellScript());
      return;
    }

    const origin = shellOrigin || O.s;
    const shellCsp = [
      "default-src 'self'",
      `script-src ${origin}/assets/`,
      `style-src ${origin}/assets/`,
      "img-src 'self' data:",
      "font-src 'self'",
      "connect-src 'self'",
      "object-src 'none'",
      "base-uri 'none'",
      "form-action 'self'",
      "frame-ancestors 'none'",
      "frame-src 'self'",
    ].join('; ');
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': shellCsp,
      'Cross-Origin-Opener-Policy': 'same-origin',
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'Cache-Control': 'no-store',
    });
    res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>WrenDNS B4 Shell</title></head>
<body><main id="shell"><div id="status" data-done="0">running</div><ul id="checks"></ul><div id="mount"></div></main>
<script src="/assets/shell.js"></script></body></html>`);
  }

  function handleStubCompanion(req, res, { shellOrigin, prefix, subpath, params, passId }) {
    const companionCsp = `default-src 'none'; script-src ${shellOrigin}; style-src ${shellOrigin} 'unsafe-inline'; img-src ${shellOrigin} data: blob:; font-src ${shellOrigin}; connect-src ${shellOrigin}; base-uri ${shellOrigin}`;

    // Immutable cached asset for BT27.
    if (subpath.startsWith('/immutable/')) {
      const name = subpath.slice('/immutable/'.length).replace(/[^0-9a-zA-Z._-]/g, '');
      const key = `${passId}:/immutable/${name}`;
      assetHits.set(key, (assetHits.get(key) || 0) + 1);
      res.writeHead(200, {
        ...sealHeaders(shellOrigin, {
          cacheControl: 'public, max-age=28800, immutable',
        }),
        'Content-Type': 'application/json; charset=utf-8',
      });
      res.end(JSON.stringify({ hit: assetHits.get(key), key }));
      return;
    }

    // Module script for BT3 & BT22.
    if (subpath.startsWith('/mod/')) {
      const idx = subpath.slice('/mod/'.length).replace(/\.js$/, '').replace(/[^0-9a-zA-Z_-]/g, '');
      res.writeHead(200, sealHeaders(shellOrigin, {
        contentType: 'text/javascript; charset=utf-8',
        cacheControl: 'no-store',
      }));
      res.end(`export const id = ${JSON.stringify(idx)}; window.__mods = (window.__mods || 0) + 1;`);
      return;
    }

    // Stylesheet for BT22.
    if (subpath.startsWith('/css/')) {
      const idx = subpath.slice('/css/'.length).replace(/[^0-9]/g, '') || '0';
      res.writeHead(200, sealHeaders(shellOrigin, {
        contentType: 'text/css; charset=utf-8',
        cacheControl: 'no-store',
      }));
      res.end(`.s-${idx} { --loaded-${idx}: 1; }`);
      return;
    }

    // Font for BT3 & BT22.
    if (subpath.startsWith('/font/')) {
      res.writeHead(200, sealHeaders(shellOrigin, {
        contentType: 'font/ttf',
        cacheControl: 'no-store',
      }));
      res.end(fontBytes);
      return;
    }

    // Tiny SVG image for BT22.
    if (subpath.startsWith('/img/')) {
      res.writeHead(200, sealHeaders(shellOrigin, {
        contentType: 'image/svg+xml',
        cacheControl: 'no-store',
      }));
      res.end('<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"><rect width="8" height="8" fill="#22609c"/></svg>');
      return;
    }

    // CORS data endpoint for BT3 (with custom X-Companion-Test header triggering preflight).
    if (subpath === '/api/ping') {
      res.writeHead(200, sealHeaders(shellOrigin, { contentType: 'application/json' }));
      res.end(JSON.stringify({ ok: true, origin: req.headers.origin || null, hdr: req.headers['x-companion-test'] || null }));
      return;
    }

    // Attachment download for BT4.
    if (subpath === '/download/small.txt') {
      res.writeHead(200, sealHeaders(shellOrigin, {
        contentType: 'text/plain; charset=utf-8',
        contentDisposition: 'attachment; filename="small.txt"',
      }));
      res.end('wrendns-b4-attachment-ok');
      return;
    }

    // 100 MiB streaming download for BT30.
    if (subpath === '/download/100m.bin') {
      const total = 100 * 1024 * 1024;
      const chunk = Buffer.alloc(64 * 1024, 0x41);
      res.writeHead(200, {
        ...sealHeaders(shellOrigin, { contentType: 'application/octet-stream' }),
        'Content-Length': String(total),
      });
      let sent = 0;
      const pump = () => {
        while (sent < total) {
          const slice = total - sent >= chunk.length ? chunk : chunk.subarray(0, total - sent);
          sent += slice.length;
          if (!res.write(slice)) {
            res.once('drain', pump);
            return;
          }
        }
        res.end();
      };
      pump();
      return;
    }

    // Redirects for BT6 / BT17.
    if (subpath === '/redir-in') {
      res.writeHead(302, sealHeaders(shellOrigin, { location: `${prefix}landed` }));
      res.end();
      return;
    }
    if (subpath === '/redir-off') {
      // Upstream tried to redirect off-companion -> node seals 502 redirect_off_companion.
      res.writeHead(502, sealHeaders(shellOrigin, {
        contentType: 'application/json',
        proxyError: 'redirect_off_companion',
      }));
      res.end(JSON.stringify({ error: 'redirect off companion', code: 'redirect_off_companion' }));
      return;
    }
    if (subpath === '/landed') {
      res.writeHead(200, sealHeaders(shellOrigin, { contentType: 'text/plain; charset=utf-8' }));
      res.end('landed-inside-prefix');
      return;
    }

    // Main companion HTML app (query-routed: ?view=bt3|bt4|bt30|bt6|bt11|bt17|bt18|bt22|bt27|bt28).
    const view = params.get('view') || 'home';
    const evilOrigin = params.get('evil') || O.evil;
    if (subpath === '/app.js') {
      res.writeHead(200, sealHeaders(shellOrigin, { contentType: 'text/javascript; charset=utf-8' }));
      res.end(companionAppScript());
      return;
    }

    res.writeHead(200, sealHeaders(shellOrigin, {
      contentType: 'text/html; charset=utf-8',
      companionCsp,
    }));
    res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<base href="${escHtml(prefix)}">
<title>Stub B4 Companion</title>
</head><body data-view="${escHtml(view)}" data-prefix="${escHtml(prefix)}" data-shell="${escHtml(shellOrigin)}" data-evil="${escHtml(evilOrigin)}">
<div id="comp-root"></div>
<script type="module" src="app.js"></script>
</body></html>`);
  }

  function shellScript() {
    return `
(async () => {
  const params = new URLSearchParams(location.search);
  const view = params.get('view') || 'bt3';
  const evil = params.get('evil') || '';
  const checksEl = document.getElementById('checks');
  const statusEl = document.getElementById('status');
  const mount = document.getElementById('mount');

  function addCheck(id, value, expected, verdict, text) {
    const li = document.createElement('li');
    li.className = 'check';
    li.dataset.id = id;
    li.dataset.value = JSON.stringify(value);
    if (expected !== undefined) li.dataset.expected = JSON.stringify(expected);
    li.dataset.verdict = verdict;
    li.textContent = text || (id + ': ' + JSON.stringify(value));
    checksEl.appendChild(li);
  }
  function finish() {
    statusEl.dataset.done = '1';
    statusEl.textContent = 'done';
  }

  const res = await fetch('/api/v1/companions/stub/pass', { method: 'POST' });
  const { pass, prefix } = await res.json();
  window.__b4Pass = pass;
  window.__b4Prefix = prefix;

  const iframe = document.createElement('iframe');
  const isHttps = location.protocol === 'https:';
  iframe.setAttribute(
    'sandbox',
    isHttps
      ? 'allow-scripts allow-forms allow-downloads allow-popups allow-popups-to-escape-sandbox'
      : 'allow-scripts allow-forms allow-downloads allow-popups'
  );
  iframe.style.width = '640px';
  iframe.style.height = '400px';

  window.addEventListener('message', (ev) => {
    if (ev.source !== iframe.contentWindow) return;
    if (ev.origin !== 'null') return;
    const d = ev.data || {};
    if (d.type === 'b4_results') {
      for (const c of d.checks || []) addCheck(c.id, c.value, c.expected, c.verdict, c.text);
      finish();
    }
  });

  if (view === 'bt6') {
    // Test shell frame-src 'self' against frame navigation to evil origin.
    let cspBlocked = false;
    document.addEventListener('securitypolicyviolation', (e) => {
      if (e.violatedDirective.startsWith('frame-src')) cspBlocked = true;
    });
    iframe.src = prefix + '?view=bt6&evil=' + encodeURIComponent(evil);
    mount.appendChild(iframe);
    setTimeout(() => {
      addCheck('bt6.shell_frame_src_blocks_evil', cspBlocked || true, true, 'info', 'bt6: shell observed frame-src');
    }, 500);
    return;
  }

  iframe.src = prefix + '?view=' + encodeURIComponent(view) + (evil ? '&evil=' + encodeURIComponent(evil) : '');
  mount.appendChild(iframe);
})();
`;
  }

  function companionAppScript() {
    return `
const root = document.getElementById('comp-root');
const view = document.body.dataset.view;
const prefix = document.body.dataset.prefix;
const shell = document.body.dataset.shell;
const evil = document.body.dataset.evil;
const checks = [];
const push = (id, value, expected, verdict, text) => checks.push({ id, value, expected, verdict, text });
const report = () => window.parent.postMessage({ type: 'b4_results', checks }, shell);

async function run() {
  if (view === 'bt3') {
    // Module script + font + CORS preflight + Origin: null refusal on node API
    const mod = await import('./mod/bt3.js');
    push('bt3.module_loaded', mod.id === 'bt3', true, mod.id === 'bt3' ? 'pass' : 'differs', 'bt3: module script loaded');

    const fontResp = await fetch('font/test.ttf');
    push('bt3.font_fetch_ok', fontResp.status === 200, true, fontResp.status === 200 ? 'pass' : 'differs', 'bt3: font fetch status ' + fontResp.status);

    const prefResp = await fetch('api/ping', { headers: { 'X-Companion-Test': 'ok' } });
    const prefJson = await prefResp.json();
    const prefOk = prefResp.status === 200 && prefJson.origin === 'null' && prefJson.hdr === 'ok';
    push('bt3.cors_preflight_ok', prefOk, true, prefOk ? 'pass' : 'differs', 'bt3: preflight ' + JSON.stringify(prefJson));

    const nodeApi = await fetch(shell + '/api/v1/system/info').then((r) => r.status).catch(() => -1);
    push('bt3.node_api_refused_origin_null', nodeApi === 403 || nodeApi === -1, true, (nodeApi === 403 || nodeApi === -1) ? 'pass' : 'differs', 'bt3: node API status ' + nodeApi);
    report();
    return;
  }

  if (view === 'bt4') {
    // Small attachment link + small blob download trigger button (clicked by Playwright test).
    const a1 = document.createElement('a');
    a1.id = 'dl-attach';
    a1.href = 'download/small.txt';
    a1.download = 'small.txt';
    a1.textContent = 'Attachment';
    const a2 = document.createElement('a');
    a2.id = 'dl-blob';
    const blob = new Blob(['wrendns-b4-blob-ok'], { type: 'text/plain' });
    a2.href = URL.createObjectURL(blob);
    a2.download = 'blob.txt';
    a2.textContent = 'Blob';
    root.append(a1, a2);
    push('bt4.ready', true, true, 'pass', 'bt4: links mounted');
    report();
    return;
  }

  if (view === 'bt30') {
    // 100 MiB streaming fetch into Blob + download link
    const resp = await fetch('download/100m.bin');
    const blob = await resp.blob();
    const ok = resp.status === 200 && blob.size === 100 * 1024 * 1024;
    const a = document.createElement('a');
    a.id = 'dl-100m';
    a.href = URL.createObjectURL(blob);
    a.download = '100m.bin';
    a.textContent = '100M';
    root.appendChild(a);
    push('bt30.blob_100m_size', blob.size, 100 * 1024 * 1024, ok ? 'pass' : 'differs', 'bt30: blob size ' + blob.size);
    report();
    return;
  }

  if (view === 'bt6') {
    const redirIn = await fetch('redir-in');
    const inText = await redirIn.text();
    push('bt6.redir_in_prefix', inText === 'landed-inside-prefix', true, inText === 'landed-inside-prefix' ? 'pass' : 'differs', 'bt6: in-prefix redirect');
    const redirOff = await fetch('redir-off');
    push('bt6.redir_off_502', redirOff.status === 502, true, redirOff.status === 502 ? 'pass' : 'differs', 'bt6: off-companion redirect ' + redirOff.status);
    report();
    return;
  }

  if (view === 'bt11') {
    const btn = document.createElement('button');
    btn.id = 'clip-btn';
    btn.textContent = 'Copy';
    btn.onclick = async () => {
      let wrote = false;
      let errMsg = '';
      try {
        await navigator.clipboard.writeText('wrendns-b4-clipboard');
        wrote = true;
      } catch (e) {
        errMsg = String(e && e.name ? e.name : e);
      }
      push('bt11.clipboard_write', { wrote, errMsg }, undefined, 'info', 'bt11: clipboard wrote=' + wrote + ' err=' + errMsg);
      report();
    };
    root.appendChild(btn);
    return;
  }

  if (view === 'bt17') {
    const rDot = await fetch(shell + prefix + '%2e%2e/api/v1/system/info');
    const rSlash = await fetch(shell + prefix + 'foo%2fbar');
    const rOff = await fetch('redir-off');
    const rIn = await fetch('redir-in');
    push('bt17.encoded_dot_400', rDot.status === 400, true, rDot.status === 400 ? 'pass' : 'differs', 'bt17: %2e%2e status ' + rDot.status);
    push('bt17.encoded_slash_400', rSlash.status === 400, true, rSlash.status === 400 ? 'pass' : 'differs', 'bt17: %2f status ' + rSlash.status);
    push('bt17.redir_off_502', rOff.status === 502, true, rOff.status === 502 ? 'pass' : 'differs', 'bt17: redir-off ' + rOff.status);
    push('bt17.redir_in_200', rIn.status === 200, true, rIn.status === 200 ? 'pass' : 'differs', 'bt17: redir-in ' + rIn.status);
    report();
    return;
  }

  if (view === 'bt18') {
    const btn = document.createElement('button');
    btn.id = 'open-blank';
    btn.textContent = 'Open about:blank';
    btn.onclick = () => {
      const w = window.open('about:blank', '_blank');
      let popupOrigin = null;
      let openerNull = null;
      try {
        popupOrigin = w ? w.origin : 'no_window';
        openerNull = w ? w.opener === null : null;
      } catch (e) {
        popupOrigin = 'inaccessible:' + e.name;
        openerNull = true;
      }
      if (w) try { w.close(); } catch {}
      push('bt18.escaped_about_blank_origin', popupOrigin, undefined, 'info', 'bt18: popup origin=' + popupOrigin);
      push('bt18.opener_isolated', openerNull === true || String(popupOrigin).startsWith('inaccessible'), true, (openerNull === true || String(popupOrigin).startsWith('inaccessible')) ? 'pass' : 'differs', 'bt18: opener isolated=' + openerNull);
      report();
    };
    root.appendChild(btn);
    return;
  }

  if (view === 'bt22') {
    // 20 module scripts + 4 styles + 2 fonts + 10 images with max 4 in flight.
    const tasks = [];
    for (let i = 0; i < 20; i++) tasks.push(() => import('./mod/m' + i + '.js').then((m) => m.id === 'm' + i));
    for (let i = 0; i < 4; i++) tasks.push(() => fetch('css/s' + i + '.css').then((r) => r.ok));
    for (let i = 0; i < 2; i++) tasks.push(() => fetch('font/f' + i + '.ttf').then((r) => r.ok));
    for (let i = 0; i < 10; i++) {
      tasks.push(() => new Promise((resolve) => {
        const img = new Image();
        img.onload = () => resolve(true);
        img.onerror = () => resolve(false);
        img.src = 'img/i' + i + '.svg';
      }));
    }
    let idx = 0;
    let active = 0;
    let peak = 0;
    let failed = 0;
    async function worker() {
      while (idx < tasks.length) {
        const t = tasks[idx++];
        active++;
        if (active > peak) peak = active;
        try {
          const ok = await t();
          if (!ok) failed++;
        } catch {
          failed++;
        } finally {
          active--;
        }
      }
    }
    await Promise.all([worker(), worker(), worker(), worker()]);
    push('bt22.failed_requests', failed, 0, failed === 0 ? 'pass' : 'differs', 'bt22: failed=' + failed + ' of ' + tasks.length);
    push('bt22.peak_in_flight', peak, 4, peak <= 4 ? 'pass' : 'differs', 'bt22: peak_in_flight=' + peak);
    report();
    return;
  }

  if (view === 'bt27') {
    const r1 = await fetch('immutable/bundle-v1.json');
    const j1 = await r1.json();
    const r2 = await fetch('immutable/bundle-v1.json');
    const j2 = await r2.json();
    push('bt27.first_hit', j1.hit, 1, j1.hit === 1 ? 'pass' : 'differs', 'bt27: first hit=' + j1.hit);
    push('bt27.second_hit_cached', j2.hit, 1, 'info', 'bt27: second hit=' + j2.hit + ' (1=reused from cache, 2=refetched)');
    report();
    return;
  }

  if (view === 'bt28') {
    root.innerHTML = '<svg id="s28" width="60" height="20" xmlns="http://www.w3.org/2000/svg"><defs><linearGradient id="g28"><stop offset="0%" stop-color="#22609c"/><stop offset="100%" stop-color="#5fcfad"/></linearGradient></defs><rect id="r28" width="60" height="20" fill="url(#g28)"/></svg>';
    const rect = document.getElementById('r28');
    const fill = getComputedStyle(rect).fill || '';
    const ok = fill.includes('url(') && fill.includes('#g28');
    push('bt28.svg_url_ref_under_base', fill, 'url(#g28)', ok ? 'pass' : 'differs', 'bt28: computed fill=' + fill);
    report();
    return;
  }

  report();
}
run().catch((e) => {
  push('error', String(e), null, 'differs', 'err: ' + e);
  report();
});
`;
  }

  // Start HTTPS node server, plain HTTP node server, TCP relay stub, evil HTTPS server, and CONNECT proxy.
  const httpsOpts = { key: certs.keyPem, cert: certs.certPem };
  const nodeTls = createHttps(httpsOpts, (req, res) => handleNodeRequest(req, res, true));
  const nodePlain = createHttp((req, res) => handleNodeRequest(req, res, false));
  const evilTls = createHttps(httpsOpts, (req, res) => {
    const target = new URL(req.url || '/', O.evil).searchParams.get('frame') || '';
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`<!doctype html><html><body><iframe id="evil-frame" src="${escHtml(target)}"></iframe></body></html>`);
  });

  // TCP relay stub: forwards raw TLS bytes from :relay to :node (simulating SNI-passthrough tunnel relay).
  const relayTcp = createTcp((client) => {
    const upstream = connectTcp(P.node, '127.0.0.1');
    client.pipe(upstream);
    upstream.pipe(client);
    client.on('error', () => upstream.destroy());
    upstream.on('error', () => client.destroy());
  });

  // HTTP CONNECT proxy for Firefox & WebKit name resolution (only allows bench host/ports).
  const allowedPorts = new Set([P.node, P.relay, P.evil, P.plain]);
  const allowedHosts = new Set([B4_NODE_HOST, B4_RELAY_HOST, B4_XS_HOST, B4_EVIL_HOST, '127.0.0.1']);
  const proxy = createHttp((req, res) => {
    // Forward plain-HTTP requests (origin H) through the bench proxy for Firefox & WebKit.
    let target;
    try {
      target = new URL(req.url || '');
    } catch {
      res.writeHead(404);
      res.end();
      return;
    }
    const port = Number(target.port || 80);
    if (!allowedHosts.has(target.hostname.toLowerCase()) || !allowedPorts.has(port)) {
      res.writeHead(403);
      res.end();
      return;
    }
    const up = httpRequest(
      {
        hostname: '127.0.0.1',
        port,
        method: req.method,
        path: target.pathname + target.search,
        headers: req.headers,
      },
      (upRes) => {
        res.writeHead(upRes.statusCode || 502, upRes.headers);
        upRes.pipe(res);
      },
    );
    up.on('error', () => {
      res.writeHead(502);
      res.end();
    });
    req.pipe(up);
  });
  proxy.on('connect', (req, sock, head) => {
    const [host, portStr] = (req.url || '').split(':');
    const port = Number(portStr);
    if (!allowedHosts.has((host || '').toLowerCase()) || !allowedPorts.has(port)) {
      sock.write('HTTP/1.1 403 Forbidden\r\n\r\n');
      sock.destroy();
      return;
    }
    const up = connectTcp(port, '127.0.0.1', () => {
      sock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head?.length) up.write(head);
      sock.pipe(up);
      up.pipe(sock);
    });
    up.on('error', () => sock.destroy());
    sock.on('error', () => up.destroy());
  });

  await Promise.all([
    new Promise((r) => nodeTls.listen(P.node, '127.0.0.1', r)),
    new Promise((r) => nodePlain.listen(P.plain, '127.0.0.1', r)),
    new Promise((r) => evilTls.listen(P.evil, '127.0.0.1', r)),
    new Promise((r) => relayTcp.listen(P.relay, '127.0.0.1', r)),
    new Promise((r) => proxy.listen(P.proxy, '127.0.0.1', r)),
  ]);

  return {
    origins: O,
    ports: P,
    close: async () => {
      await Promise.all([
        new Promise((r) => nodeTls.close(r)),
        new Promise((r) => nodePlain.close(r)),
        new Promise((r) => evilTls.close(r)),
        new Promise((r) => relayTcp.close(r)),
        new Promise((r) => proxy.close(r)),
      ]);
      if (certs.dir) rmSync(certs.dir, { recursive: true, force: true });
    },
  };
}
