// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: FLT-005, OBS-903 (T58.2, ADR-1148 points 1 and 3) — the query log's row actions: a quick rule
// (allow or block this name for a device, its group or everyone) and a log exclusion (hide a name or a
// device), each through the API that already exists, each with the call that takes it back. Every write
// carries If-Match (the configuration version read just before), and an Undo changes only what its own
// action wrote.
import { api, ApiError, type S } from './api';
import { href } from './router.svelte';
import { canPerm } from './session.svelte';
import { routerKey, routerLabel } from './router-name';

export type Scope = 'device' | 'group' | 'everyone';
export type Span = '60' | 'today' | 'always';
export type Action = 'allow' | 'block';

export const SPANS: { v: Span; l: string; words: string }[] = [
  { v: '60', l: '1 hour', words: 'for 1 hour' },
  { v: 'today', l: 'Until midnight', words: 'until midnight' },
  { v: 'always', l: 'Always', words: 'until removed' },
];

type Link = { href: string; label: string };
/** What an action did, and how to take it back (absent when the person may not). */
export type Done = { text: string; link: Link; undo?: () => Promise<void> };

/** A refusal with a place to look. */
export class ActionError extends Error {
  link: Link;
  constructor(message: string, link: Link) {
    super(message);
    this.link = link;
  }
}
const rulesLink = (): Link => ({ href: href('/rules'), label: 'View rule' });
const exclLink = (): Link => ({ href: href('/settings', { tab: 'queries' }), label: 'View exclusions' });
const stale = (e: unknown, msg: string, link: Link) => (e instanceof ApiError && e.status === 412 ? new ActionError(msg, link) : e);

/** Minutes until local midnight (at least 1). */
export function untilMidnight(): number {
  const now = new Date();
  const end = new Date(now);
  end.setHours(24, 0, 0, 0);
  return Math.max(1, Math.round((end.getTime() - now.getTime()) / 60000));
}

const norm = (s: string) => s.trim().toLowerCase().replace(/\.$/, '');
const sameSet = (a: string[], b: string[]) => a.length === b.length && a.every((x) => b.some((y) => norm(y) === norm(x)));

/** A name that covers a whole top-level or second-level public domain: too broad to act on without asking. */
export function isBroadName(name: string): boolean {
  const l = norm(name).split('.');
  return l.length <= 1 || (l.length === 2 && /^(com?|net|org|gov|edu|ac|or|ne|go)$/.test(l[0]) && l[1].length === 2);
}

/** The device a row stands for: how to name it in a rule and in the log exclusions, and every key that means it. */
export type Device = { label: string; rule: string; log: string; ids: string[] };

/**
 * The row's `clientName` is the best name WrenDNS has, not always a configured `[[client]]`. A rule or
 * exclusion needs a key the server resolves: the configured name, a router's name (`hostname:<label>`),
 * or the address.
 */
export async function deviceFor(r: S['QueryRow']): Promise<Device> {
  const addr = r.client;
  const name = r.clientName;
  if (!name) return { label: addr, rule: addr, log: addr, ids: [addr] };
  const configured = (await api.clients().catch(() => ({ items: [] as S['ClientInfo'][] }))).items.find((c) => norm(c.name) === norm(name));
  if (configured) return { label: configured.name, rule: configured.name, log: configured.name, ids: [configured.name, addr] };
  const label = routerLabel(name);
  const leases = (await api.dhcpLeases().catch(() => ({ items: [] as S['DhcpLease'][] }))).items;
  const router = label && leases.some((l) => l.source === 'router' && !l.offline && l.hostname && routerLabel(l.hostname) === label);
  // A router's name follows the device across addresses for a rule; the log exclusions know only addresses and configured names.
  return router ? { label: name, rule: routerKey(name), log: addr, ids: [routerKey(name), addr] } : { label: name, rule: addr, log: addr, ids: [addr] };
}

type Rule = S['RuleInfo'];
/** The rule made through the API that already covers this name for exactly this scope, and whether only a file rule does. */
export function findRule(rules: Rule[], domain: string, scope: Scope, ids: string[], group?: string | null): { rule?: Rule; fileOnly: boolean } {
  const covers = (r: Rule) => {
    if (norm(r.domain) !== norm(domain)) return false;
    if (scope === 'device') return r.groups.length === 0 && r.devices.length === 1 && ids.some((i) => norm(i) === norm(r.devices[0]));
    if (scope === 'group') return r.devices.length === 0 && !!group && sameSet(r.groups, [group]);
    return r.devices.length === 0 && r.groups.length === 0;
  };
  const hit = rules.filter(covers);
  const rule = hit.find((r) => r.source === 'api');
  return { rule, fileOnly: !rule && hit.length > 0 };
}

const asInput = (r: Rule): S['RuleInput'] => ({ action: r.action, domain: r.domain, devices: r.devices, groups: r.groups, expires: r.expires ?? undefined, note: r.note ?? undefined });
const sameRule = (a: Rule, b: Rule) =>
  a.action === b.action && norm(a.domain) === norm(b.domain) && a.devices.join() === b.devices.join() && a.groups.join() === b.groups.join() && (a.expires ?? null) === (b.expires ?? null);

/** Allow or block `r.name` (with its subdomains) for the row's device, its group or everyone. */
export async function quickRule(r: S['QueryRow'], action: Action, scope: Scope, span: Span): Promise<Done> {
  const dev = scope === 'device' ? await deviceFor(r) : null;
  const group = scope === 'group' ? r.group : null;
  const { items, etag } = await api.rulesVersioned();
  const { rule: existing, fileOnly } = findRule(items, r.name, scope, dev?.ids ?? [], group);
  const body: S['RuleInput'] = {
    action,
    domain: r.name,
    devices: dev ? [dev.rule] : [],
    groups: group ? [group] : [],
    forMinutes: span === 'always' ? undefined : span === 'today' ? untilMidnight() : Number(span),
    note: existing?.note ?? undefined,
  };
  const id = existing?.id ?? `r-${Date.now().toString(36)}`;
  try {
    await api.putRule(id, body, false, undefined, etag);
  } catch (e) {
    throw stale(e, 'The rules changed while this was being made. Nothing was saved; try again.', rulesLink());
  }
  const written = (await api.rulesVersioned()).items.find((x) => x.id === id);
  const who = dev ? dev.label : group ? `group ${group}` : 'everyone';
  const when = SPANS.find((s) => s.v === span)!.words;
  const may = existing ? canPerm('rules', 'update') : canPerm('rules', 'remove');
  return {
    text: `${existing ? 'Changed the rule: ' : ''}${action === 'allow' ? 'Allowed' : 'Blocked'} ${r.name} for ${who} ${when}.${fileOnly ? ' A rule for it in the config file stays; this one was added beside it.' : ''}`,
    link: rulesLink(),
    undo:
      may && written
        ? async () => {
            const now = await api.rulesVersioned();
            const cur = now.items.find((x) => x.id === id);
            if (!cur) return;
            if (!sameRule(cur, written)) throw new ActionError('The rule changed since, so Undo left it as it is.', rulesLink());
            try {
              if (existing) await api.putRule(id, asInput(existing), false, undefined, now.etag);
              else await api.deleteRule(id, now.etag);
            } catch (e) {
              throw stale(e, 'The rules changed just now, so Undo left them as they are.', rulesLink());
            }
          }
        : undefined,
  };
}

type Def = Record<string, unknown>;
type Excl = { def: Def; stored: boolean; etag?: string };
/** The configuration version first, then the section: a write in between makes the version stale, never the data. */
async function readExclusions(): Promise<Excl> {
  const { etag } = await api.rulesVersioned();
  const e = (await api.configEntries('exclusions')).items.find((x) => x.name === 'default');
  return { def: (e?.definition ?? {}) as Def, stored: e?.source === 'override', etag };
}
const stable = (v: unknown): string =>
  JSON.stringify(v, (_k, x) => (x && typeof x === 'object' && !Array.isArray(x) ? Object.fromEntries(Object.entries(x as Def).sort(([a], [b]) => (a < b ? -1 : 1))) : x));

/** The section without its default `log` (the server leaves an all-empty one out when it writes the section back). */
function canon(d: Def): Def {
  const log = Object.fromEntries(Object.entries((d.log ?? {}) as Def).filter(([, v]) => !(v === false || (Array.isArray(v) && v.length === 0))));
  const { log: _log, ...rest } = d;
  return Object.keys(log).length ? { ...rest, log } : rest;
}

/** Add `add` to `[exclusions.log] <field>`; the write replaces the section, so the rest is sent as it is. */
async function hide(field: 'domains' | 'clients', add: string[], what: string): Promise<Done> {
  const before = await readExclusions();
  const log = (before.def.log ?? {}) as Def;
  const have = Array.isArray(log[field]) ? (log[field] as string[]) : [];
  const fresh = add.filter((a) => !have.some((h) => norm(h) === norm(a)));
  if (!fresh.length) return { text: `${what} is already kept out of the log.`, link: exclLink() };
  try {
    await api.putEntry('exclusions', 'default', { ...before.def, log: { ...log, [field]: [...have, ...fresh] } }, false, undefined, before.etag);
  } catch (e) {
    throw stale(e, 'The exclusions changed while this was being made. Nothing was saved; open Settings to look.', exclLink());
  }
  const may = before.stored ? canPerm('exclusions', 'update') : canPerm('exclusions', 'update') && canPerm('exclusions', 'remove');
  return {
    text:
      `Added ${fresh.join(' and ')} to the log exclusions. These queries also stay out of event sinks and SIEM; they are still answered and counted.` +
      (before.stored ? '' : " Exclusions are now managed in the UI, and the config file's [exclusions] no longer applies.") +
      (before.def.enabled === false ? ' Exclusions are switched off in Settings.' : ''),
    link: exclLink(),
    undo: may
      ? async () => {
          const now = await readExclusions();
          const nlog = (now.def.log ?? {}) as Def;
          const cur = Array.isArray(nlog[field]) ? (nlog[field] as string[]) : [];
          const left = cur.filter((c) => !fresh.some((f) => norm(f) === norm(c)));
          if (left.length === cur.length) return;
          const next = { ...now.def, log: { ...nlog, [field]: left } };
          try {
            // Back to the file's own section only when nothing but this action's entries differ.
            if (!before.stored && stable(canon(next)) === stable(canon(before.def))) await api.deleteEntry('exclusions', 'default', false, now.etag);
            else await api.putEntry('exclusions', 'default', next, false, undefined, now.etag);
          } catch (e) {
            throw stale(e, 'The exclusions changed just now, so Undo left them as they are. Open Settings to look.', exclLink());
          }
        }
      : undefined,
  };
}

/** The entries a hidden name adds. */
export const namePattern = (name: string) => [norm(name), `*.${norm(name)}`];
/** Keep the name and everything under it out of the query log. */
export const hideName = (r: S['QueryRow']) => hide('domains', namePattern(r.name), r.name);
/** Keep the device out of the query log (by its address, or its configured name). */
export async function hideDevice(r: S['QueryRow']): Promise<Done> {
  const d = await deviceFor(r);
  return hide('clients', [d.log], d.label === d.log ? d.log : `${d.label} (${d.log})`);
}
