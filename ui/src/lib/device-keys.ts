// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: FLT-005, OBS-903, OBS-907 (T58.2, T58.4) — how a rule or a log exclusion names a device. One place, so the query
// log's row menu and the Compare devices view follow the same strict rules: a configured device is named only when the
// thing being named IS that device's entry, a router's host name is a key only for a block and only when exactly one
// live lease carries it, and everything else is the address (a name a device sets for itself is never a key).
import { api, type S } from './api';
import { routerKey, routerLabel } from './router-name';

export const norm = (s: string) => s.trim().toLowerCase().replace(/\.$/, '');

/**
 * The device a row stands for: how to name it in a rule and in the log exclusions, and every key that means it.
 * `hostname` is set when the rule names a router's host name (it then applies to every device that has that
 * name); `warn` when a lookup failed and the address was used.
 */
export type Device = { label: string; rule: string; log: string; ids: string[]; hostname?: string; warn?: string };

/** Live router leases that carry a host name: the names a router gave, not offline. */
export const liveRouterLeases = (leases: S['DhcpLease'][]) => leases.filter((l) => l.source === 'router' && !l.offline && l.hostname);

/**
 * The row's `clientName` is the best name WrenDNS has, not always a configured `[[client]]`, and a device
 * sets its own DHCP and mDNS names, so a name is trusted only when it is a configured device. A router's
 * name (`hostname:<label>`) is used only for a block, only when a live router lease at the row's own
 * address gave it, and only when no other live lease carries the same label; an allow, and everything
 * else, is keyed by address.
 */
export async function deviceKey(addr: string, name: string | null, action: 'allow' | 'block' = 'block'): Promise<Device> {
  if (!name) return { label: addr, rule: addr, log: addr, ids: [addr] };
  let warn: string | undefined;
  const read = async <T>(f: () => Promise<{ items: T[] }>): Promise<T[]> => {
    try {
      return (await f()).items;
    } catch {
      warn = 'Could not read the devices, so this uses the address.';
      return [];
    }
  };
  const clients = await read(() => api.clients());
  const configured = clients.find((c) => norm(c.name) === norm(name));
  if (configured) {
    const rk = routerLabel(configured.name) ? [routerKey(configured.name)] : [];
    return { label: configured.name, rule: configured.name, log: configured.name, ids: [configured.name, ...rk, addr] };
  }
  const live = liveRouterLeases(await read(() => api.dhcpLeases()));
  const mine = live.filter((l) => l.ip === addr);
  const label = mine.length === 1 ? routerLabel(mine[0].hostname!) : '';
  const shared = label && live.some((l) => l !== mine[0] && routerLabel(l.hostname!) === label);
  if (action === 'block' && label && !shared) {
    return { label: name, rule: routerKey(mine[0].hostname!), log: addr, ids: [routerKey(mine[0].hostname!), addr], hostname: label, warn };
  }
  return { label: name, rule: addr, log: addr, ids: [addr], warn };
}
