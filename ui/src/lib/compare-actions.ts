// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: OBS-907, FLT-005 (T58.4, ADR-1148 point 2) — "Allow for all of them" on the Compare devices view: one
// quick rule that names every compared device, made through the rules API as the query log's row menu does
// (If-Match on every write, Undo that changes only what it wrote). A rule that already names exactly these
// devices for this name is changed, not doubled.
import { api, ApiError, type S } from './api';
import { href } from './router.svelte';
import { canPerm } from './session.svelte';
import { isRouterKey, routerLabel, routerLabelOf } from './router-name';
import { ActionError, SPANS, untilMidnight, type Done, type Span } from './log-actions';

/** A compared device as the picker holds it: its value (addresses comma-separated, a router name or a workload) and its label. */
export type CompareDev = { value: string; label: string };

const link = () => ({ href: href('/rules'), label: 'View rule' });
const norm = (s: string) => s.trim().toLowerCase().replace(/\.$/, '');
const sameSet = (a: string[], b: string[]) => a.length === b.length && a.every((x) => b.some((y) => norm(y) === norm(x)));
const sameRule = (a: S['RuleInfo'], b: S['RuleInfo']) =>
  a.action === b.action && norm(a.domain) === norm(b.domain) && a.devices.join() === b.devices.join() && a.groups.join() === b.groups.join() && (a.expires ?? null) === (b.expires ?? null);
const asInput = (r: S['RuleInfo']): S['RuleInput'] => ({ action: r.action, domain: r.domain, devices: r.devices, groups: r.groups, expires: r.expires ?? undefined, note: r.note ?? undefined });

/**
 * The keys a rule names the devices by: a configured device by its name, otherwise each address. A router's host
 * name is turned into the addresses live router leases gave it (an allow never keys by a name a device sets itself),
 * and a Kubernetes workload cannot be named in a rule.
 */
export async function ruleKeys(devs: CompareDev[]): Promise<string[]> {
  const configured = new Set((await api.clients().catch(() => ({ items: [] as S['ClientInfo'][] }))).items.map((c) => norm(c.name)));
  let leases: S['DhcpLease'][] | null = null;
  const keys: string[] = [];
  for (const d of devs) {
    if (configured.has(norm(d.label))) {
      keys.push(d.label);
      continue;
    }
    for (const t of d.value.split(',').map((x) => x.trim()).filter(Boolean)) {
      if (isRouterKey(t)) {
        leases ??= (await api.dhcpLeases().catch(() => ({ items: [] as S['DhcpLease'][] }))).items;
        const want = routerLabelOf(t);
        const ips = leases.filter((l) => l.source === 'router' && !l.offline && l.hostname && routerLabel(l.hostname) === want).map((l) => l.ip);
        if (!ips.length) throw new ActionError(`No live router lease gives the name ${want} an address, so a rule can’t name ${d.label}. Compare it by address instead.`, { href: href('/clients'), label: 'Open Clients' });
        keys.push(...ips);
      } else if (t.includes('/') && !t.includes(':') && !/^\d/.test(t)) {
        throw new ActionError(`${d.label} is a Kubernetes workload, which a rule can’t name. Compare its pod addresses instead.`, link());
      } else keys.push(t);
    }
  }
  return [...new Set(keys)];
}

/** Allow `name` (with its subdomains) for every compared device. */
export async function allowForAll(name: string, devs: CompareDev[], span: Span): Promise<Done> {
  const keys = await ruleKeys(devs);
  const { items, etag } = await api.rulesVersioned();
  const existing = items.find((r) => r.source === 'api' && norm(r.domain) === norm(name) && r.groups.length === 0 && sameSet(r.devices, keys));
  const body: S['RuleInput'] = {
    action: 'allow',
    domain: name,
    devices: keys,
    groups: [],
    forMinutes: span === 'always' ? undefined : span === 'today' ? untilMidnight() : Number(span),
    note: existing?.note ?? undefined,
  };
  const id = existing?.id ?? `r-${Date.now().toString(36)}`;
  const stale = (e: unknown, m: string) => (e instanceof ApiError && e.status === 412 ? new ActionError(m, link()) : e);
  try {
    await api.putRule(id, body, false, undefined, etag);
  } catch (e) {
    throw stale(e, 'The rules changed while this was being made. Nothing was saved; try again.');
  }
  const written = await api.rulesVersioned().then((v) => v.items.find((x) => x.id === id)).catch(() => undefined);
  const may = existing ? canPerm('rules', 'update') : canPerm('rules', 'remove');
  return {
    text: `${existing ? 'Changed the rule: ' : ''}Allowed ${name} for ${devs.map((d) => d.label).join(', ')} ${SPANS.find((s) => s.v === span)!.words}.`,
    link: link(),
    undo:
      may && written
        ? async () => {
            const now = await api.rulesVersioned();
            const cur = now.items.find((x) => x.id === id);
            if (!cur) return;
            if (!sameRule(cur, written)) throw new ActionError('The rule changed since, so Undo left it as it is.', link());
            try {
              if (existing) await api.putRule(id, asInput(existing), false, undefined, now.etag);
              else await api.deleteRule(id, now.etag);
            } catch (e) {
              throw stale(e, 'The rules changed just now, so Undo left them as they are.');
            }
          }
        : undefined,
  };
}

/** The address of the Compare devices view for these devices (each device once; one may hold several addresses) and a window. */
export function compareHref(devices: string[], from = '-1h'): string {
  const p = new URLSearchParams({ view: 'compare' });
  for (const d of devices) p.append('device', d);
  if (from !== '-1h') p.set('from', from);
  return `#/queries?${p}`;
}
