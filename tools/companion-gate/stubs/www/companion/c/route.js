// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.19): the route check of section 7.14.7, shared by the embed entry and the
// launch page of the stub companion.
window.gateCheckRoute = function gateCheckRoute(route) {
  if (typeof route !== 'string' || !route.startsWith('/') || route.startsWith('//')) return false;
  if (/[\\\u0000-\u001f]/.test(route)) return false;
  let u;
  try {
    u = new URL(route, location.origin);
  } catch {
    return false;
  }
  if (u.origin !== location.origin) return false;
  let p;
  try {
    p = decodeURIComponent(u.pathname).toLowerCase();
  } catch {
    return false;
  }
  return !p.startsWith('/.well-known/wrendns-companion/');
};

// The bench's own origins, from the data block the stub put in this page (read as data).
window.gateOrigins = function gateOrigins() {
  try {
    return JSON.parse(document.getElementById('gate-origins').textContent);
  } catch {
    return { origins: {}, launchOrigins: [], frameOrigins: [] };
  }
};

// An origin from the query, accepted only if it is exactly one of `allowed`; the answer is the
// allow-list's own string, or null.
window.gateSafeOrigin = function gateSafeOrigin(value, allowed) {
  let u;
  try {
    u = new URL(String(value));
  } catch {
    return null;
  }
  return allowed.find((o) => o === u.origin && u.pathname === '/' && !u.search && !u.hash && !u.username && !u.password) ?? null;
};

// A route from the query, accepted only if it passes `gateCheckRoute` and names one of the stub's
// own landing pages; the answer is that page's path (a constant) and the query string, or `fallback`.
const GATE_ROUTE_PAGES = ['/t/handoff-landed.html', '/t/a9-landed.html'];
window.gateSafeRoute = function gateSafeRoute(raw, fallback) {
  if (!window.gateCheckRoute(raw)) return fallback;
  const u = new URL(raw, location.origin);
  const page = GATE_ROUTE_PAGES.find((p) => p === u.pathname);
  return page ? page + u.search : fallback;
};
