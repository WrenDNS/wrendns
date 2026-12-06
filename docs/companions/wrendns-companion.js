// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.23, ADR-1121): Framework-neutral browser helper for WrenDNS Companion
// Contract v1 (Option A embedded frame + P5 new-tab callback). Not part of WrenDNS ui/dist.

const V = 1;
const WK = '/.well-known/wrendns-companion/';
const BASE = `${WK}v1`;
const SCHEME_KEY = 'wrendns_companion_scheme';
const TOKEN_RE = /^--(brand|type|space|radius)-[a-z0-9-]+$/;
const bytesOf = (s) => (typeof TextEncoder !== 'undefined' ? new TextEncoder().encode(s).length : s.length);

export const isEmbedded = () => typeof window !== 'undefined' && window.parent !== window;

export function randomId(n = 16) {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function checkRoute(raw, fallback = '/') {
  if (typeof raw !== 'string' || !raw.startsWith('/') || raw.startsWith('//') || /[\\\x00-\x1f\x7f]/.test(raw)) {
    return { route: fallback, valid: false };
  }
  try {
    const u = new URL(raw, location.origin);
    if (u.origin !== location.origin) return { route: fallback, valid: false };
    if (decodeURIComponent(u.pathname).toLowerCase().startsWith(WK)) {
      return { route: fallback, valid: false };
    }
    if (bytesOf(u.pathname) > 1024 || bytesOf(u.search) > 2048 || bytesOf(u.hash) > 256) {
      return { route: fallback, valid: false };
    }
    return { route: u.pathname + u.search + u.hash, valid: true };
  } catch {
    return { route: fallback, valid: false };
  }
}

export function readCachedScheme() {
  if (!isEmbedded()) return null;
  try {
    const v = sessionStorage.getItem(SCHEME_KEY);
    return v === 'light' || v === 'dark' ? v : null;
  } catch {
    return null;
  }
}

export function applyTheme(theme, { persistScheme = true } = {}) {
  if (!theme || typeof document === 'undefined') return;
  const r = document.documentElement;
  if (theme.scheme === 'light' || theme.scheme === 'dark') {
    r.dataset.theme = theme.scheme;
    if (persistScheme && isEmbedded()) {
      try { sessionStorage.setItem(SCHEME_KEY, theme.scheme); } catch {}
    }
  }
  if (theme.tokens && typeof theme.tokens === 'object') {
    for (const [k, v] of Object.entries(theme.tokens)) {
      if (TOKEN_RE.test(k) && typeof v === 'string') r.style.setProperty(k, v);
    }
  }
}

const getJson = (u) =>
  fetch(u, { cache: 'no-store', credentials: 'same-origin' })
    .then((r) => (r.ok ? r.json() : null))
    .catch(() => null);

const postJson = async (u, body) => {
  const r = await fetch(u, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const parsed = r.status === 204 ? null : await r.json().catch(() => ({ code: 'internal', error: 'Invalid JSON' }));
  return { ok: r.ok, status: r.status, body: parsed };
};

const helloLoop = (origins, msg) => {
  let n = 0;
  let stopped = false;
  const send = () => {
    if (stopped || ++n > 20) return stop();
    for (const o of origins) window.parent.postMessage(msg, o);
  };
  const id = setInterval(send, 500);
  const stop = () => {
    if (!stopped) { stopped = true; clearInterval(id); }
  };
  send();
  return stop;
};

const curLoc = (fn) =>
  typeof fn === 'function'
    ? fn()
    : {
        path: location.pathname,
        query: location.search,
        fragment: location.hash,
        title: (typeof document !== 'undefined' ? document.title : '').slice(0, 80),
      };

const localChoiceActions = (basePath, pendingId, { onOk, onNothingPending, onFail, onCancelExtra }) => ({
  confirm: async () => {
    const c = await postJson(`${basePath}/handoff`, { confirm: 'replace_local', pending: pendingId });
    if (c.ok) return onOk(c.body);
    if (c.status === 409 && c.body?.code === 'nothing_pending') return onNothingPending(c.body);
    onFail(c.body);
  },
  cancel: async () => {
    await postJson(`${basePath}/handoff`, { confirm: 'keep_local', pending: pendingId });
    return onCancelExtra?.();
  },
});

export async function startEmbed({
  route,
  fallbackRoute = '/',
  basePath = BASE,
  onInit,
  onLocalSession,
  onError,
  onRefused,
} = {}) {
  const q = new URLSearchParams(location.search);
  const checked = checkRoute(route ?? q.get('route') ?? fallbackRoute, fallbackRoute);
  const qt = q.get('theme');
  if (qt === 'light' || qt === 'dark') applyTheme({ scheme: qt });
  if (!isEmbedded()) {
    location.replace(checked.route);
    return { embedded: false, route: checked.route, destroy() {} };
  }

  const fo = await getJson(`${basePath}/frame-origins`);
  const origins = Array.isArray(fo?.frame_origins) ? fo.frame_origins : [];
  const pre = await postJson(`${basePath}/pre-session`, { purpose: 'signin', mode: 'frame' });
  if (!pre.ok) {
    onError?.(pre.body);
    return { embedded: true, route: checked.route, destroy() {} };
  }

  const docId = randomId(16);
  let parentOrigin = null;
  let waiting = true;
  const post = (m) => parentOrigin && window.parent.postMessage({ wrendns: V, doc_id: docId, ...m }, parentOrigin);
  const fail = (b) => {
    post({ type: 'handoff_failed', request_id: null, code: b?.code || 'internal' });
    onError?.(b);
  };

  const onMessage = async (e) => {
    if (e.source !== window.parent || !origins.includes(e.origin) || (parentOrigin && e.origin !== parentOrigin)) return;
    const d = e.data;
    if (!d || d.wrendns !== V || d.doc_id !== docId) return;
    if (d.type === 'init') { parentOrigin = e.origin; stopHello(); applyTheme(d.theme); return onInit?.(d); }
    if (d.type === 'ticket_refused' && d.request_id === null) { waiting = false; return onRefused?.(d); }
    if (d.type === 'handoff' && d.request_id === null && waiting && parentOrigin) {
      waiting = false;
      const r = await postJson(`${basePath}/handoff`, { ticket: d.ticket });
      if (r.ok) return location.replace(checked.route);
      if (r.status === 409 && r.body?.code === 'local_session') {
        const u = new URL(checked.route, location.origin);
        return onLocalSession?.(
          r.body,
          localChoiceActions(basePath, r.body.pending, {
            onOk: () => location.replace(checked.route),
            onNothingPending: () => location.reload(),
            onFail: fail,
            onCancelExtra: () => ({
              openTab: () => post({ type: 'open_tab', path: u.pathname, query: u.search, fragment: u.hash }),
            }),
          }),
        );
      }
      fail(r.body);
    }
  };

  window.addEventListener('message', onMessage);
  const stopHello = helloLoop(origins, {
    wrendns: V, type: 'hello', contract: V, doc: 'embed', doc_id: docId, nonce: pre.body.nonce,
  });
  return {
    embedded: true,
    docId,
    route: checked.route,
    destroy() { stopHello(); window.removeEventListener('message', onMessage); },
  };
}

export async function startCallback({ ticket, basePath = BASE, fallbackRoute = '/', onLocalSession, onError } = {}) {
  const tok = ticket ?? (typeof document !== 'undefined' ? document.body?.dataset?.ticket : '');
  const launch = (b) => {
    const q = new URLSearchParams();
    if (b?.code) q.set('error', b.code);
    if (b?.return) q.set('return', b.return);
    if (b?.route) q.set('route', b.route);
    return `${basePath}/launch?${q}`;
  };
  const goFail = (b) => (b?.return ? location.replace(launch(b)) : onError?.(b));
  const r = await postJson(`${basePath}/handoff`, { ticket: tok });
  if (r.ok) { location.replace(checkRoute(r.body?.route ?? fallbackRoute, fallbackRoute).route); return r; }
  if (r.status === 409 && r.body?.code === 'local_session') {
    onLocalSession?.(
      r.body,
      localChoiceActions(basePath, r.body.pending, {
        onOk: (b) => location.replace(checkRoute(b?.route ?? fallbackRoute, fallbackRoute).route),
        onNothingPending: (b) => location.replace(launch({ return: b?.return, route: b?.route })),
        onFail: goFail,
      }),
    );
    return r;
  }
  goFail(r.body);
  return r;
}

export function connectApp({
  basePath = BASE,
  getLocation,
  onInit,
  onRoute,
  onTheme,
  onExpiring,
  onSignedOut,
  onStepUpResult,
  onSessionChanged,
  onError,
} = {}) {
  if (!isEmbedded()) {
    return {
      embedded: false,
      docId: null,
      ready: Promise.resolve(),
      navigated() {},
      openTab() {},
      openNode() {},
      destroy() {},
      reauth: async () => ({ ok: false, code: 'not_embedded' }),
      requestStepUp: async () => ({ ok: false, code: 'not_embedded' }),
      fetchWithSession: (input, init) => fetch(input, init),
    };
  }
  const cached = readCachedScheme();
  if (cached) applyTheme({ scheme: cached }, { persistScheme: false });

  const docId = randomId(16);
  const pending = new Map();
  let origins = [];
  let parentOrigin = null;
  let sid = null;
  let stopHello = () => {};
  let dead = false;
  let reauthP = null;
  let lastNav = 0;
  let navT = null;
  let nextNav = null;

  const post = (m) => parentOrigin && window.parent.postMessage({ wrendns: V, doc_id: docId, ...m }, parentOrigin);
  const toEmbed = () => {
    const l = curLoc(getLocation);
    location.replace(`${basePath}/embed?route=${encodeURIComponent(l.path + (l.query || '') + (l.fragment || ''))}`);
  };
  const flushNav = () => {
    navT = null;
    if (!nextNav || !parentOrigin) return;
    lastNav = Date.now();
    const l = nextNav;
    nextNav = null;
    post({
      type: 'navigated',
      path: l.path,
      query: l.query || '',
      fragment: l.fragment || '',
      title: String(l.title || '').slice(0, 80),
    });
  };
  const navigated = (loc) => {
    nextNav = loc || curLoc(getLocation);
    if (!parentOrigin) return;
    const wait = 100 - (Date.now() - lastNav);
    if (wait <= 0) flushNav();
    else if (!navT) navT = setTimeout(flushNav, wait);
  };
  const askTicket = async (preBody, mkMsg, retried = false) => {
    const pre = await postJson(`${basePath}/pre-session`, preBody);
    if (!pre.ok) return { ok: false, code: pre.body?.code || 'internal', body: pre.body };
    const request_id = randomId(12);
    const p = new Promise((resolve) => pending.set(request_id, { resolve, preBody, mkMsg, retried }));
    post(mkMsg(pre.body.nonce, request_id));
    return p;
  };
  const reauth = () =>
    reauthP ||
    (reauthP = askTicket({ purpose: 'signin', mode: 'frame' }, (nonce, request_id) => ({
      type: 'reauth', nonce, request_id,
    })).finally(() => { reauthP = null; }));

  const requestStepUp = async ({ reason, action, requireSecondFactor } = {}) => {
    const extra = {
      ...(action != null ? { action } : {}),
      ...(requireSecondFactor != null ? { require_second_factor: !!requireSecondFactor } : {}),
    };
    const rsn = String(reason || '').slice(0, 64);
    const res = await askTicket(
      { purpose: 'step_up', mode: 'frame', reason: rsn, ...extra },
      (nonce, request_id) => ({ type: 'step_up', reason: rsn, nonce, request_id, ...extra }),
    );
    onStepUpResult?.(res);
    return res;
  };

  const onMessage = async (e) => {
    if (dead || e.source !== window.parent || !origins.includes(e.origin) || (parentOrigin && e.origin !== parentOrigin)) return;
    const d = e.data;
    if (!d || d.wrendns !== V || d.doc_id !== docId) return;
    if (d.type === 'init') { parentOrigin = e.origin; stopHello(); applyTheme(d.theme); navigated(curLoc(getLocation)); return onInit?.(d); }
    if (d.type === 'route') return onRoute?.(d);
    if (d.type === 'theme') { applyTheme(d); return onTheme?.(d); }
    if (d.type === 'expiring') return onExpiring?.(d);
    if (d.type === 'signed_out') { sid = null; await postJson(`${basePath}/end`, { sid: d.sid }); return onSignedOut?.(d); }
    const req = d.request_id ? pending.get(d.request_id) : null;
    if (!req) return;
    pending.delete(d.request_id);
    if (d.type === 'step_up_cancelled') return req.resolve({ ok: false, cancelled: true, code: 'step_up_cancelled' });
    if (d.type === 'ticket_refused') {
      if (d.code === 'rate_limited' && !req.retried) {
        const ms = Math.max(0, Number(d.retry_after || 1)) * 1000;
        return setTimeout(() => askTicket(req.preBody, req.mkMsg, true).then(req.resolve), ms);
      }
      return req.resolve({ ok: false, cancelled: false, code: d.code, retry_after: d.retry_after });
    }
    if (d.type === 'handoff') {
      const r = await postJson(`${basePath}/handoff`, { ticket: d.ticket });
      if (r.ok) { if (r.body?.sid) sid = r.body.sid; return req.resolve({ ok: true, handoff: r.body }); }
      if (r.status === 409 && r.body?.code === 'local_session') { toEmbed(); return req.resolve({ ok: false, code: 'local_session' }); }
      post({ type: 'handoff_failed', request_id: d.request_id, code: r.body?.code || 'internal' });
      onError?.(r.body);
      return req.resolve({ ok: false, code: r.body?.code || 'internal', body: r.body });
    }
  };

  window.addEventListener('message', onMessage);
  const ready = (async () => {
    const [fo, sess] = await Promise.all([getJson(`${basePath}/frame-origins`), getJson(`${basePath}/session`)]);
    if (dead) return;
    if (Array.isArray(fo?.frame_origins)) origins = fo.frame_origins;
    if (sess?.source === 'wrendns' && sess.sid) sid = sess.sid;
    if (origins.length) {
      stopHello = helloLoop(origins, { wrendns: V, type: 'hello', contract: V, doc: 'app', doc_id: docId });
    }
  })();

  const isContract = (input) => {
    try {
      const raw = typeof input === 'string' ? input : input?.url || '';
      return new URL(raw, location.origin).pathname.startsWith(WK);
    } catch {
      return false;
    }
  };

  async function fetchWithSession(input, init = {}) {
    await ready;
    const go = () => {
      const headers = new Headers(init.headers || (typeof input !== 'string' && input?.headers) || undefined);
      if (!isContract(input)) {
        headers.set('WrenDNS-Embedded', '1');
        if (sid) headers.set('WrenDNS-Sid', sid);
      }
      return fetch(input, { ...init, credentials: init.credentials ?? 'same-origin', headers });
    };
    let res = await go();
    if (res.status === 401 && !isContract(input) && (await reauth()).ok) res = await go();
    if (res.status === 409 && !isContract(input)) {
      const b = await res.clone().json().catch(() => null);
      if (b?.code === 'local_session') toEmbed();
      else if (b?.code === 'session_changed') onSessionChanged?.(b);
    }
    return res;
  }

  return {
    embedded: true,
    docId,
    ready,
    get sid() { return sid; },
    setSid(v) { sid = v; },
    navigated,
    reauth,
    requestStepUp,
    openTab: ({ path, query = '', fragment = '' }) => post({ type: 'open_tab', path, query, fragment }),
    openNode: (route, params = {}) => post({ type: 'open_node', route, params }),
    fetchWithSession,
    destroy() {
      dead = true;
      stopHello();
      if (navT) clearTimeout(navT);
      window.removeEventListener('message', onMessage);
      pending.clear();
    },
  };
}
