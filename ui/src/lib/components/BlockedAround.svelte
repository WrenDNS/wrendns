<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: OBS-907 (T58.4, ADR-1148 point 2) — "Blocked around this": for a logged query, the same name blocked for
  // other devices, and this device's other blocked names, within ten minutes either side. Two reads of the query
  // log (the same role, exclusions and cluster as the log itself), each bounded to its newest 200 rows.
  import { api, type S } from '../api';
  import { href } from '../router.svelte';
  import { logTime, num } from '../format';
  import Drawer from './Drawer.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  let { row, device, onclose }: { row: S['QueryRow']; device: string; onclose: () => void } = $props();

  const SIDE = 600; // seconds either side
  const LIMIT = 200;
  const at = $derived(Math.floor(row.tsUnixMicros / 1_000_000));
  const iso = (s: number) => new Date(s * 1000).toISOString().replace(/\.\d+Z$/, 'Z');
  const win = $derived({ from: iso(at - SIDE), to: iso(at + SIDE + 1) });

  let others = $state<S['QueryRow'][] | null>(null);
  let sameDevice = $state<S['QueryRow'][] | null>(null);
  // A read that hit its limit has more behind it: its empty or short list is then "none in the newest rows".
  let moreOthers = $state(false);
  let moreSame = $state(false);
  let missing = $state<string[]>([]);
  let error = $state<unknown>(null);

  // The server leaves out what this drawer does not show (this device's own rows of the name, and the name's rows
  // of this device), so a device that retries a name many times cannot fill the limit and hide the rest.
  $effect(() => {
    const seen = new Set<string>();
    Promise.all([
      api.queries({ name: row.name, match: 'exact', status: 'blocked', client: device, clientNot: true, ...win, limit: LIMIT }),
      api.queries({ client: device, status: 'blocked', name: row.name, match: 'exact', nameNot: true, ...win, limit: LIMIT }),
    ])
      .then(([a, b]) => {
        others = a.items;
        sameDevice = b.items;
        moreOthers = !!a.nextCursor;
        moreSame = !!b.nextCursor;
        for (const m of [...(a.missingNodes ?? []), ...(b.missingNodes ?? [])]) seen.add(m);
        missing = [...seen];
      })
      .catch((e) => (error = e));
  });

  /** One line per name, with how many times and when (seconds from the query). */
  const names = $derived.by(() => {
    const m = new Map<string, { name: string; n: number; list?: string | null; rule?: string | null; near: number }>();
    for (const r of sameDevice ?? []) {
      const k = r.name.toLowerCase();
      const off = Math.abs(Math.floor(r.tsUnixMicros / 1_000_000) - at);
      const e = m.get(k);
      if (e) (e.n++, (e.near = Math.min(e.near, off)));
      else m.set(k, { name: r.name, n: 1, list: r.list, rule: r.rule, near: off });
    }
    return [...m.values()].sort((a, b) => a.near - b.near);
  });
  const away = (r: S['QueryRow']) => {
    const d = Math.floor(r.tsUnixMicros / 1_000_000) - at;
    return d === 0 ? 'same second' : `${Math.abs(d)} s ${d < 0 ? 'before' : 'after'}`;
  };
  const dev = (r: S['QueryRow']) => r.clientName ?? r.client;
</script>

<Drawer title={`Blocked around ${row.name}`} {onclose}>
  <p class="muted small">
    Blocked queries within 10 minutes either side of {logTime(row.time)}, from the whole cluster.<HelpButton id="compare-devices" />
  </p>
  <ErrorNote {error} />
  {#if others === null && !error}
    <p class="muted">Loading…</p>
  {:else if others && sameDevice}
    <section data-testid="around-others">
      <h3>{row.name} blocked for other devices</h3>
      {#if others.length === 0}
        <p class="empty small">{moreOthers ? 'None among the newest' : 'No other device had it blocked in this time.'}</p>
      {:else}
        <table class="around">
          <thead><tr><th>Device</th><th>When</th><th>Blocked by</th></tr></thead>
          <tbody>
            {#each others as r (r.tsUnixMicros + r.client)}
              <tr>
                <td><a href={href('/queries', { client: r.client, status: 'blocked', from: 'all' })}>{dev(r)}</a></td>
                <td class="small nowrap">{logTime(r.time)} · {away(r)}</td>
                <td class="small">{r.list ?? '–'}{#if r.rule}<div class="muted">{r.rule}</div>{/if}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
    </section>
    <section data-testid="around-device">
      <h3>Other names blocked for {row.clientName ?? row.client}</h3>
      {#if names.length === 0}
        <p class="empty small">{moreSame ? 'None among the newest' : 'This device had nothing else blocked in this time.'}</p>
      {:else}
        <table class="around">
          <thead><tr><th>Name</th><th class="num">Queries</th><th>Blocked by</th></tr></thead>
          <tbody>
            {#each names as n (n.name)}
              <tr>
                <td class="mono name">{n.name}</td>
                <td class="num">{num(n.n)}</td>
                <td class="small">{n.list ?? '–'}{#if n.rule}<div class="muted">{n.rule}</div>{/if}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
    </section>
    {#if moreOthers}<p class="notice small" data-testid="around-more-others">Only the newest {LIMIT} blocked queries of {row.name} from other devices are read; there are more in this time.</p>{/if}
    {#if moreSame}<p class="notice small" data-testid="around-more-same">Only the newest {LIMIT} other blocked queries of this device are read; there are more in this time.</p>{/if}
    {#if missing.length}<p class="notice warn small" data-testid="around-missing">Not reached: {missing.join(', ')}. Their queries are not listed.</p>{/if}
    <p class="small"><a href={href('/queries', { view: 'compare', device: device, from: '-1h' })} data-testid="around-compare">Compare devices…</a></p>
  {/if}
</Drawer>

<style>
  h3 {
    margin: 16px 0 6px;
    font-size: 14px;
  }
  .around {
    width: 100%;
    border-collapse: collapse;
  }
  .around th,
  .around td {
    padding: 4px 8px 4px 0;
    text-align: left;
    vertical-align: top;
  }
  .around th.num,
  .around td.num {
    text-align: right;
  }
  .name {
    word-break: break-all;
  }
  .nowrap {
    white-space: nowrap;
  }
</style>
