// REQ: OBS-003, API-010 (T24.34, ADR-1013) — the devices the query log's client filter offers:
// by the name you gave, the router's name, mDNS and the inventory, each with its address and MAC.
import { api } from './api';
import { isRouterKey, routerKey } from './router-name';
import type { PickItem } from './components/Picker.svelte';

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
const MAC = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;
const isIp = (s: string) => !MAC.test(s) && (IPV4.test(s) || (s.includes(':') && /^[0-9a-f:.]+$/i.test(s)));

/** What was typed in full as a client that no list names: an address or a router name key. */
export function typedClient(typed: string): PickItem | null {
  const t = typed.trim();
  if (isRouterKey(t) && t.length > 'hostname:'.length) {
    const v = routerKey(t.slice('hostname:'.length));
    return { value: v, label: v.slice('hostname:'.length), secondary: 'router name', kind: 'clients' };
  }
  return isIp(t) ? { value: t, label: t, secondary: 'address', kind: 'clients' } : null;
}

interface Acc {
  label: string;
  rank: number;
  /** The configured device's name when the address is in its own entry (a name from a lease or a top list is not). */
  configured?: string;
  ips: Set<string>;
  macs: Set<string>;
}

/**
 * One item per device address: named devices first (the name you gave, ranked highest), then what routers
 * and mDNS call them, then the last hour's busiest clients. A named device with several addresses (IPv4 and
 * IPv6, or a MAC that holds more than one lease) is one item whose value lists them all, comma-separated, so
 * picking the device finds every address it queries from.
 */
export async function deviceItems(): Promise<PickItem[]> {
  const [clients, leases, seen] = await Promise.all([
    api.clients().catch(() => null),
    api.dhcpLeases().catch(() => null),
    api.top('clients', 100, undefined, undefined, undefined, 'rolling').catch(() => null),
  ]);
  const byIp = new Map<string, Acc>();
  const put = (ip: string, label: string, rank: number, mac?: string) => {
    const a = byIp.get(ip) ?? { label, rank: -1, ips: new Set([ip]), macs: new Set<string>() };
    if (rank > a.rank) {
      a.label = label;
      a.rank = rank;
      a.configured = rank === 4 ? label : undefined;
    }
    if (mac) a.macs.add(mac.toLowerCase());
    byIp.set(ip, a);
  };
  const ipOfMac = new Map<string, string>();
  const ipsOfMac = new Map<string, Set<string>>();
  for (const l of leases?.items ?? []) {
    if (l.mac) ipsOfMac.set(l.mac.toLowerCase(), (ipsOfMac.get(l.mac.toLowerCase()) ?? new Set<string>()).add(l.ip));
    if (l.mac && !l.offline) ipOfMac.set(l.mac.toLowerCase(), l.ip);
    put(l.ip, l.clientName ?? l.hostname ?? l.ip, l.clientName ? 3 : l.hostname ? 2 : 0, l.mac || undefined);
  }
  const multi: { label: string; ips: string[]; macs: string[] }[] = [];
  const offline = new Set((leases?.items ?? []).filter((l) => l.offline).map((l) => l.ip));
  for (const c of clients?.items ?? []) {
    const ips = c.match.filter(isIp);
    const macs = c.match.filter((m) => MAC.test(m));
    const viaMac = macs.map((m) => ipOfMac.get(m.toLowerCase())).filter((x): x is string => !!x);
    const router = c.match.find(isRouterKey);
    const viaLease = macs.flatMap((m) => [...(ipsOfMac.get(m.toLowerCase()) ?? [])]);
    const all = [...new Set([...ips, ...viaMac, ...viaLease])];
    if (!all.length && router) put(router, c.name, 4);
    for (const ip of all) put(ip, c.name, 4, macs[0]);
    if (all.length > 1) multi.push({ label: c.name, ips: all, macs });
  }
  for (const t of seen?.items ?? []) put(t.key, t.name ?? t.key, t.name ? 3 : 0);
  const grouped = new Set(multi.flatMap((m) => m.ips));
  const groups = multi.map((m) => ({
    value: m.ips.join(','),
    label: m.label,
    secondary: [m.ips.join(', '), ...m.macs, m.ips.every((ip) => offline.has(ip)) ? 'offline' : ''].filter(Boolean).join(' · '),
    kind: 'clients',
    configured: m.label,
    rank: 4,
  }));
  return [...[...byIp.entries()].filter(([ip]) => !grouped.has(ip))
    .map(([ip, a]) => ({
      value: ip,
      label: a.label,
      secondary: [ip === a.label ? '' : isRouterKey(ip) ? 'router name' : ip, ...a.macs, offline.has(ip) ? 'offline' : ''].filter(Boolean).join(' · '),
      kind: 'clients',
      configured: a.configured,
      rank: a.rank,
    })), ...groups]
    .sort((x, y) => y.rank - x.rank || x.label.localeCompare(y.label))
    .map(({ rank: _r, ...i }) => i);
}
