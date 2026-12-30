// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: DSC-918 (T31.24, owner decision 2026-12-18) — where every CMDB link in the node UI goes. With the CMDB
// companion (registry entry `cmdb`) registered and enabled, the companion owns the CMDB: its pages open in the
// shell (`#/c/cmdb/...`), the old built-in addresses forward there, and the built-in page is read-only. Its
// health does not change that: a companion that is down keeps the CMDB, and its notice links to the read-only
// built-in page. Without a registered CMDB companion nothing here changes; an entry that is only a link owns nothing.
import { companionShellHash, companionsState } from './companions.svelte';
import { href } from './router.svelte';

/** The registry entry id that owns the CMDB. */
export const CMDB_COMPANION_ID = 'cmdb';

/** Whether the CMDB companion is registered and enabled (health not considered). Reactive when read in a derived. */
export function cmdbCompanionOwns(): boolean {
  return companionsState.items.some((c) => c.id === CMDB_COMPANION_ID && c.enabled !== false && !c.link);
}

/** The companion's address without the `#`: its root, or one CI by its uid (`/c/cmdb/ci/<uid>`). */
export function cmdbCompanionPath(ci?: string | null): string {
  return companionShellHash(CMDB_COMPANION_ID, {
    path: ci ? `/ci/${encodeURIComponent(ci)}` : '/',
    query: '',
    fragment: '',
  }).slice(1);
}

/** The built-in CMDB's address. `readOnly` marks the page the down-state notice opens, which never forwards. */
export function cmdbBuiltinHref(ci?: string | null, readOnly = false): string {
  return href('/cmdb', { ci: ci ?? undefined, readonly: readOnly ? '1' : undefined });
}

/** Where a CMDB link goes: the companion while it is registered, else the built-in page. */
export function cmdbHref(ci?: string | null): string {
  return cmdbCompanionOwns() ? `#${cmdbCompanionPath(ci)}` : cmdbBuiltinHref(ci);
}

/**
 * REQ: DSC-918 (#361) - a health notice's link to the CMDB goes where the CMDB's links go: the companion while it is
 * registered, else the built-in page as it stands. The read-only address and every other link stay as given.
 */
export function cmdbNoticeHref(link: string | undefined): string | undefined {
  const m = link ? /^#\/cmdb(?:\?(.*))?$/.exec(link) : null;
  if (!m) return link;
  const params = new URLSearchParams(m[1] ?? '');
  if (params.has('readonly') || !cmdbCompanionOwns()) return link;
  return `#${cmdbCompanionPath(params.get('ci'))}`;
}

/** The companion path an old built-in address (`#/cmdb`, `#/cmdb?ci=<id>`) forwards to, or null when it stays. */
export function cmdbForward(path: string, params: URLSearchParams): string | null {
  if (path !== '/cmdb' || params.has('readonly') || !cmdbCompanionOwns()) return null;
  return cmdbCompanionPath(params.get('ci'));
}
