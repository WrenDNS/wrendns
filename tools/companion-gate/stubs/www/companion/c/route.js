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
