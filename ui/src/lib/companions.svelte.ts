// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906, API-005 (T31.22; ADR-1121 points 5, 6, 10, 11) — reactive companion menu store,
// shell route parsing and validation (§7.14.7, §8.3), longest-prefix active-page matching (§7.14.8),
// frozen theme token snapshot (§8.11), and closed failure wording tables (§7.14.10).

import { api, ApiError, type S } from './api';

export interface CompanionRoute {
  path: string;
  query: string;
  fragment: string;
}

export interface CompanionShellTarget {
  id: string;
  route: CompanionRoute;
}

export interface CompanionLaunchTarget {
  id: string;
  nonce: string;
  stepUp: boolean;
  secondFactor: boolean;
}

export const companionsState = $state({
  items: [] as S['CompanionEntry'][],
  homeDomain: null as string | null,
  loaded: false,
  /** Current navigated path inside the active companion frame (for sidebar longest-prefix mark). */
  activeId: null as string | null,
  activePath: '/' as string,
  /** Whether the next companion route change originated from a menu click or a page/hash load. */
  pendingRouteFrom: 'load' as 'load' | 'menu',
  /** Callback registered by the mounted CompanionPane so node sign-out posts `signed_out`. */
  activeFrame: null as { id: string; sendSignedOut: () => void } | null,
});

export async function refreshCompanions(): Promise<void> {
  try {
    const res = await api.companions();
    companionsState.items = res.companions;
    companionsState.homeDomain = res.homeDomain ?? null;
    companionsState.loaded = true;
  } catch {
    // Best-effort: DNS and the rest of the node UI never wait on companions.
  }
}

export function markCompanionMenuClick(): void {
  companionsState.pendingRouteFrom = 'menu';
}

export function consumeRouteFrom(): 'load' | 'menu' {
  const v = companionsState.pendingRouteFrom;
  companionsState.pendingRouteFrom = 'load';
  return v;
}

export function notifyCompanionSignedOut(): void {
  companionsState.activeFrame?.sendSignedOut();
}

const CONTROL_RE = /[\x00-\x1f\x7f]/;

/** REQ: API-906 (§7.14.7, §8.3) — validates and clamps a companion-relative path/query/fragment. */
export function sanitizeCompanionRoute(
  rawPath: string,
  rawQuery = '',
  rawFragment = '',
): CompanionRoute {
  let path = rawPath || '/';
  if (!path.startsWith('/')) path = '/' + path;
  const badPath =
    path.startsWith('//') ||
    path.includes('\\') ||
    CONTROL_RE.test(path) ||
    new TextEncoder().encode(path).length > 1024;
  let forbiddenPrefix = false;
  if (!badPath) {
    try {
      const dec = decodeURIComponent(path).toLowerCase();
      if (dec.startsWith('/.well-known/wrendns-companion/') || dec === '/.well-known/wrendns-companion') {
        forbiddenPrefix = true;
      }
    } catch {
      forbiddenPrefix = true;
    }
  }
  if (badPath || forbiddenPrefix) {
    return { path: '/', query: '', fragment: '' };
  }
  let query = rawQuery.startsWith('?') ? rawQuery.slice(1) : rawQuery;
  if (CONTROL_RE.test(query) || new TextEncoder().encode(query).length > 2048) {
    // §8.9 XDR item 5: a query over the limit is dropped and the path kept.
    query = '';
  }
  let fragment = rawFragment.startsWith('#') ? rawFragment.slice(1) : rawFragment;
  if (CONTROL_RE.test(fragment) || new TextEncoder().encode(fragment).length > 256) {
    fragment = '';
  }
  return { path, query, fragment };
}

/** Formats a relative companion URL (`/path?query#fragment`) keeping raw query bytes intact. */
export function formatCompanionRel(r: CompanionRoute): string {
  return `${r.path}${r.query ? `?${r.query}` : ''}${r.fragment ? `#${r.fragment}` : ''}`;
}

/** Formats the shell hash `#/c/<id><path>[?<query>][#<fragment>]`. */
export function companionShellHash(id: string, r: CompanionRoute): string {
  const pathPart = r.path === '/' ? '' : r.path;
  return `#/c/${encodeURIComponent(id)}${pathPart}${r.query ? `?${r.query}` : ''}${r.fragment ? `#${r.fragment}` : ''}`;
}

/** Parses `#/c/<id>[/<path>][?<query>][#<fragment>]` from `location.hash`. */
export function parseCompanionShellHash(rawHash: string): CompanionShellTarget | null {
  const h = rawHash.replace(/^#/, '');
  if (!h.startsWith('/c/')) return null;
  const rest = h.slice(3);
  const hashIdx = rest.indexOf('#');
  const beforeFrag = hashIdx >= 0 ? rest.slice(0, hashIdx) : rest;
  const fragment = hashIdx >= 0 ? rest.slice(hashIdx + 1) : '';
  const qIdx = beforeFrag.indexOf('?');
  const pathPart = qIdx >= 0 ? beforeFrag.slice(0, qIdx) : beforeFrag;
  const query = qIdx >= 0 ? beforeFrag.slice(qIdx + 1) : '';
  const slashIdx = pathPart.indexOf('/');
  const rawId = slashIdx >= 0 ? pathPart.slice(0, slashIdx) : pathPart;
  const subPath = slashIdx >= 0 ? pathPart.slice(slashIdx) : '/';
  let id: string;
  try {
    id = decodeURIComponent(rawId);
  } catch {
    return null;
  }
  if (!/^[a-z][a-z0-9-]{1,31}$/.test(id)) return null;
  return { id, route: sanitizeCompanionRoute(subPath, query, fragment) };
}

/** Parses `#/c-launch/<id>[?nonce=...&step_up=1&second_factor=1]` from `location.hash`. */
export function parseCompanionLaunchHash(rawHash: string): CompanionLaunchTarget | null {
  const h = rawHash.replace(/^#/, '');
  if (!h.startsWith('/c-launch/')) return null;
  const rest = h.slice(10);
  const qIdx = rest.indexOf('?');
  const rawId = qIdx >= 0 ? rest.slice(0, qIdx) : rest;
  const qs = qIdx >= 0 ? rest.slice(qIdx + 1) : '';
  let id: string;
  try {
    id = decodeURIComponent(rawId.replace(/\/.*$/, ''));
  } catch {
    return null;
  }
  if (!/^[a-z][a-z0-9-]{1,31}$/.test(id)) return null;
  const params = new URLSearchParams(qs);
  return {
    id,
    nonce: params.get('nonce') ?? '',
    stepUp: params.get('step_up') === '1',
    secondFactor: params.get('second_factor') === '1',
  };
}

/** REQ: API-906 (§7.14.8) — longest-prefix active page match (`/` matches only `/`). */
export function longestPrefixPage(
  pages: readonly S['CompanionPageInfo'][],
  navigatedPath: string,
): string | null {
  let bestId: string | null = null;
  let bestLen = -1;
  for (const p of pages) {
    if (p.path === '/') {
      if (navigatedPath === '/' && 1 > bestLen) {
        bestId = p.id;
        bestLen = 1;
      }
      continue;
    }
    const clean = p.path.endsWith('/') ? p.path.slice(0, -1) : p.path;
    if (
      (navigatedPath === clean || navigatedPath.startsWith(clean + '/')) &&
      clean.length > bestLen
    ) {
      bestId = p.id;
      bestLen = clean.length;
    }
  }
  return bestId;
}

/** REQ: API-906 (§7.14.7) — builds the embed entry frame URL (`<= 8 KiB`). */
export function buildEmbedUrl(origin: string, r: CompanionRoute, scheme: 'light' | 'dark'): string {
  const rel = formatCompanionRel(r);
  let url = `${origin}/.well-known/wrendns-companion/v1/embed?route=${encodeURIComponent(rel)}&theme=${scheme}`;
  if (url.length > 8192) {
    url = `${origin}/.well-known/wrendns-companion/v1/embed?route=${encodeURIComponent(r.path)}&theme=${scheme}`;
  }
  return url;
}

/** REQ: API-906 (§7.14.11) — builds the new-tab `launch` URL for `tab_signin`. */
export function buildLaunchUrl(origin: string, returnOrigin: string, r: CompanionRoute): string {
  const rel = formatCompanionRel(r);
  return `${origin}/.well-known/wrendns-companion/v1/launch?return=${encodeURIComponent(returnOrigin)}&route=${encodeURIComponent(rel)}`;
}

/** REQ: API-906 (T31.28, §8.3) — builds a validated Stage 2 pass-through iframe URL under `prefix`. */
export function buildPassFrameUrl(prefix: string, r: CompanionRoute): string | null {
  const sub = r.path.replace(/^\/+/, '');
  const rel = `${prefix}${sub}${r.query ? `?${r.query}` : ''}${r.fragment ? `#${r.fragment}` : ''}`;
  try {
    const resolved = new URL(rel, location.origin);
    if (resolved.origin !== location.origin || !resolved.pathname.startsWith(prefix)) return null;
    return `${resolved.pathname}${resolved.search}${resolved.hash}`;
  } catch {
    return null;
  }
}

/** Frozen list of 39 CSS custom properties exported to companions in `init` and `theme` (§8.11). */
export const FROZEN_THEME_TOKENS: readonly string[] = [
  ...'surface,surface-raised,surface-sunken,line,line-strong,ink,ink-muted,sky,on-sky,sky-soft,sky-strong,on-sky-strong,ok,ok-soft,warn,warn-soft,alert,alert-soft,focus-ring,font-sans,font-mono'
    .split(',')
    .map((s) => '--brand-' + s),
  ...'body,body-sm,label,h1,h2,h3'.split(',').map((s) => `--type-${s}-size`),
  ...'1,2,3,4,6,8,12'.split(',').map((s) => '--space-' + s),
  ...'sm,md,lg,full'.split(',').map((s) => '--radius-' + s),
];

/** Reads resolved shell color scheme and frozen design tokens from `:root` (§8.11). */
export function readCompanionTheme(): { scheme: 'light' | 'dark'; tokens: Record<string, string> } {
  const root = document.documentElement;
  const explicit = root.dataset.theme;
  const scheme: 'light' | 'dark' =
    explicit === 'dark' || explicit === 'light'
      ? explicit
      : window.matchMedia('(prefers-color-scheme: dark)').matches
        ? 'dark'
        : 'light';
  const style = getComputedStyle(root);
  const tokens: Record<string, string> = {};
  for (const name of FROZEN_THEME_TOKENS) tokens[name] = style.getPropertyValue(name).trim();
  return { scheme, tokens };
}

export type TicketRefusedCode =
  | 'signed_out'
  | 'rate_limited'
  | 'step_up_too_soon'
  | 'no_second_factor'
  | 'below_min_role'
  | 'not_licensed'
  | 'not_found'
  | 'secrets_locked'
  | 'node_unreachable'
  | 'internal';

/** Maps a node ticket error to the closed §7.14.10 `ticket_refused` code list. */
export function mapTicketError(err: unknown): { code: TicketRefusedCode; retry_after?: number } {
  if (err instanceof ApiError) {
    if (err.status === 401 || err.code === 'unauthenticated') return { code: 'signed_out' };
    if (err.code === 'rate_limited') return { code: 'rate_limited', retry_after: err.retryAfter ?? 60 };
    if (err.code === 'step_up_too_soon') return { code: 'step_up_too_soon', retry_after: err.retryAfter ?? 30 };
    if (err.code === 'no_second_factor' || err.code === 'below_min_role' || err.code === 'secrets_locked') {
      return { code: err.code };
    }
    if (err.code === 'companion_not_licensed' || err.code === 'companion_needs_cloud_link') return { code: 'not_licensed' };
    if (err.code === 'companion_not_found' || err.status === 404) return { code: 'not_found' };
    return { code: 'internal' };
  }
  return { code: 'node_unreachable' };
}

const REFUSAL_MSG: Record<TicketRefusedCode, string> = {
  signed_out: 'Your WrenDNS sign-in ended. Sign in again to open {L}.',
  rate_limited: 'Too many sign-in handoffs in a minute. Wait a moment and try again.',
  step_up_too_soon: 'Wait half a minute, then try again.',
  no_second_factor: '{L} needs a second factor. Turn one on in WrenDNS under your account.',
  below_min_role: 'Your WrenDNS role does not reach {L}.',
  not_licensed: '{L} needs an active WrenDNS Cloud licence on this cluster.',
  not_found: '{L} is not registered or is turned off.',
  secrets_locked: 'WrenDNS cannot sign in to companions until its secret store is unlocked.',
  node_unreachable: 'WrenDNS did not answer. Reload.',
  internal: 'WrenDNS could not sign you in to {L}.',
};

const HANDOFF_MSG: Record<string, string> = {
  ticket_invalid: '{L} could not read the sign-in from WrenDNS.',
  ticket_key: "{L} does not know this WrenDNS node's key yet. It checks every hour; an admin can give it a new pairing bundle.",
  ticket_time: 'The clocks of WrenDNS and {L} differ by more than 10 seconds.',
  ticket_expired: 'The sign-in arrived too late. Reload.',
  ticket_nonce: 'This sign-in was not started in this browser, or was already used. Reload.',
  presession_expired: 'The sign-in took too long. Start again.',
  ticket_replayed: 'This sign-in was already used. Reload.',
  ticket_tenant: '{L} belongs to another WrenDNS Cloud account, or its admin must accept the change.',
  ticket_subject: 'The step-up was for another sign-in or another action. Try the action again.',
  not_licensed: '{L} says it has no licence.',
  not_registered: '{L} is not registered with WrenDNS, or is turned off.',
  session_ended: 'Your WrenDNS sign-in ended or changed. Reload.',
  poll_failing: '{L} cannot reach WrenDNS to check sign-outs, so it cannot sign you in through WrenDNS now.',
  origin_refused: '{L} refused a request from another page.',
  bad_request: '{L} could not read the request.',
};

/** Exact §7.14.10 wording for closed node `ticket_refused` codes. */
export const ticketRefusedWords = (code: TicketRefusedCode, label: string): string =>
  REFUSAL_MSG[code].replaceAll('{L}', label);

/** Exact §7.14.10 wording for companion `handoff_failed` codes. */
export const handoffFailedWords = (code: string, label: string): string =>
  (HANDOFF_MSG[code] ?? '{L} could not sign you in.').replaceAll('{L}', label);

/** Human-readable home shell name for non-same-site notices (AC 2). */
export function homeShellLabel(nodeName: string, homeDomain: string | null): string {
  if (nodeName && homeDomain) return `https://${nodeName}.${homeDomain}`;
  if (homeDomain) return `https://<node>.${homeDomain}`;
  return nodeName || 'this node’s home HTTPS name';
}
