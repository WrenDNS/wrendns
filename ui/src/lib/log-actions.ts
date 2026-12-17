// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: FLT-005, OBS-903 (T58.2, ADR-1148 points 1 and 3) — the query log's row actions: a quick rule
// (allow or block this name for a device, its group or everyone) and a log exclusion (hide a name or a
// device), each through the API that already exists, each with the call that takes it back.
import { api, type S } from './api';
import { href } from './router.svelte';

export type Scope = 'device' | 'group' | 'everyone';
export type Span = '60' | 'today' | 'always';
export type Action = 'allow' | 'block';

export const SPANS: { v: Span; l: string; words: string }[] = [
  { v: '60', l: '1 hour', words: 'for 1 hour' },
  { v: 'today', l: 'Until midnight', words: 'until midnight' },
  { v: 'always', l: 'Always', words: 'until removed' },
];

/** What an action did, and how to take it back. */
export type Done = { text: string; link: { href: string; label: string }; undo?: () => Promise<void> };

/** Minutes until local midnight (at least 1). */
export function untilMidnight(): number {
  const now = new Date();
  const end = new Date(now);
  end.setHours(24, 0, 0, 0);
  return Math.max(1, Math.round((end.getTime() - now.getTime()) / 60000));
}

const norm = (s: string) => s.trim().toLowerCase().replace(/\.$/, '');
const sameSet = (a: string[], b: string[]) => a.length === b.length && a.every((x) => b.some((y) => norm(y) === norm(x)));

/** The rule that already covers this name for exactly this scope, if any. */
export function findRule(rules: S['RuleInfo'][], domain: string, devices: string[], groups: string[]): S['RuleInfo'] | undefined {
  return rules.find((r) => norm(r.domain) === norm(domain) && sameSet(r.devices, devices) && sameSet(r.groups, groups));
}

/** A rule as it was, to put back on Undo. */
function asInput(r: S['RuleInfo']): S['RuleInput'] {
  return { action: r.action, domain: r.domain, devices: r.devices, groups: r.groups, expires: r.expires ?? undefined, note: r.note ?? undefined };
}

/** The device a row stands for: its configured name when it has one, else its address. */
export const deviceOf = (r: S['QueryRow']) => r.clientName ?? r.client;

/** Allow or block `r.name` (with its subdomains) for the row's device, its group or everyone. */
export async function quickRule(r: S['QueryRow'], action: Action, scope: Scope, span: Span): Promise<Done> {
  const devices = scope === 'device' ? [deviceOf(r)] : [];
  const groups = scope === 'group' && r.group ? [r.group] : [];
  const existing = findRule((await api.rules()).items, r.name, devices, groups);
  const body: S['RuleInput'] = {
    action,
    domain: r.name,
    devices,
    groups,
    forMinutes: span === 'always' ? undefined : span === 'today' ? untilMidnight() : Number(span),
    note: existing?.note ?? undefined,
  };
  const id = existing?.id ?? `r-${Date.now().toString(36)}`;
  await api.putRule(id, body);
  const who = scope === 'device' ? deviceOf(r) : scope === 'group' ? `group ${r.group}` : 'everyone';
  const when = SPANS.find((s) => s.v === span)!.words;
  return {
    text: `${existing ? 'Changed the rule: ' : ''}${action === 'allow' ? 'Allowed' : 'Blocked'} ${r.name} for ${who} ${when}.`,
    link: { href: href('/rules'), label: 'View rule' },
    undo: async () => {
      if (existing) await api.putRule(existing.id, asInput(existing));
      else await api.deleteRule(id);
    },
  };
}

type Excl = { def: Record<string, unknown>; stored: boolean };
async function readExclusions(): Promise<Excl> {
  const e = (await api.configEntries('exclusions')).items.find((x) => x.name === 'default');
  return { def: (e?.definition ?? {}) as Record<string, unknown>, stored: e?.source === 'override' };
}

/** Add `add` to `[exclusions.log] <field>`; the write replaces the section, so the rest is sent as it is. */
async function hide(field: 'domains' | 'clients', add: string[], what: string): Promise<Done> {
  const { def, stored } = await readExclusions();
  const log = (def.log ?? {}) as Record<string, unknown>;
  const have = Array.isArray(log[field]) ? (log[field] as string[]) : [];
  const fresh = add.filter((a) => !have.some((h) => norm(h) === norm(a)));
  const link = { href: href('/settings', { tab: 'queries' }), label: 'View exclusions' };
  if (!fresh.length) return { text: `${what} is already kept out of the log.`, link };
  await api.putEntry('exclusions', 'default', { ...def, log: { ...log, [field]: [...have, ...fresh] } });
  return {
    text: `${what} is now kept out of the log (queries are still answered and counted)${def.enabled === false ? '; exclusions are switched off in Settings' : ''}.`,
    link,
    undo: async () => {
      if (stored) await api.putEntry('exclusions', 'default', def);
      else await api.deleteEntry('exclusions', 'default');
    },
  };
}

/** Keep the name and everything under it out of the query log. */
export const hideName = (r: S['QueryRow']) => hide('domains', [norm(r.name), `*.${norm(r.name)}`], r.name);
/** Keep the device out of the query log. */
export const hideDevice = (r: S['QueryRow']) => hide('clients', [deviceOf(r)], deviceOf(r));
