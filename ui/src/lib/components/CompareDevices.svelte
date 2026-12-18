<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: OBS-907 (T58.4, ADR-1148 point 2) — Compare devices: two or more devices and a window (last hour by
  // default, at most 7 days), one row for each blocked name with a count for each device, the names every
  // device had blocked first and marked, the list or rule that blocked each, and one step to allow a name for
  // all of them. The devices and the window are in the address (`#/queries?view=compare&device=…&device=…`).
  import { api, type S } from '../api';
  import { route } from '../router.svelte';
  import { logDate, num } from '../format';
  import { canPerm } from '../session.svelte';
  import { deviceItems, typedClient } from '../devices';
  import { SPANS, type Done, type Span } from '../log-actions';
  import { allowForAll, compareHref } from '../compare-actions';
  import { showToast } from '../toast.svelte';
  import Picker, { type PickItem } from './Picker.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  const WINDOWS = [
    { v: '-15m', l: '15 minutes' },
    { v: '-1h', l: 'Last hour' },
    { v: '-6h', l: '6 hours' },
    { v: '-24h', l: '24 hours' },
    { v: '-72h', l: '3 days' },
    { v: '-168h', l: '7 days' },
  ];
  const MAX_DEVICES = 8;

  // The devices come from the address once the picker's list is known: a configured device's name (a link from its
  // page) becomes the addresses that device queries from.
  let known = $state<PickItem[]>([]);
  let ready = $state(false);
  $effect(() => {
    void deviceItems()
      .then((d) => (known = d))
      .catch(() => {})
      .finally(() => (ready = true));
  });
  // A value in the address is a device the picker knows, an address or a router name (written in its usual form), or
  // the name of a configured device (only that: a name a device sets for itself never stands for it).
  const resolve = (v: string) =>
    known.some((k) => k.value === v)
      ? v
      : (typedClient(v)?.value ?? known.find((k) => k.configured && k.configured.toLowerCase() === v.toLowerCase())?.value ?? v);
  const urlDevices = $derived(ready ? [...new Set(route.params.getAll('device').filter(Boolean).map(resolve))] : []);
  const urlFrom = $derived(route.params.get('from') ?? '-1h');
  let sel = $state<string[]>([]);
  let from = $state('-1h');
  $effect(() => {
    sel = urlDevices;
    from = urlFrom;
  });
  const items = $derived<PickItem[]>([
    ...known,
    ...sel.filter((v) => !known.some((k) => k.value === v)).map((v) => ({ value: v, label: v.startsWith('hostname:') ? v.slice(9) : v, kind: 'clients' })),
  ]);
  const label = (v: string) => items.find((i) => i.value === v)?.label ?? v;

  let result = $state<S['DeviceCompare'] | null>(null);
  let error = $state<unknown>(null);
  let loading = $state(false);
  // Which devices the result is for: the buttons act on these, not on a picker changed since.
  let shown = $state<string[]>([]);
  let seq = 0;

  $effect(() => {
    const devices = urlDevices;
    const win = urlFrom;
    if (devices.length < 2) {
      result = null;
      error = null;
      return;
    }
    const mine = ++seq;
    loading = true;
    api
      .queriesCompare(devices, { from: win })
      .then((r) => {
        if (mine !== seq) return;
        result = r;
        shown = devices;
        error = null;
      })
      .catch((e) => {
        if (mine !== seq) return;
        result = null;
        error = e;
      })
      .finally(() => {
        if (mine === seq) loading = false;
      });
  });

  function go(e: SubmitEvent) {
    e.preventDefault();
    if (sel.length < 2) return;
    location.hash = compareHref(sel, from);
  }

  const canAllow = $derived(canPerm('rules', 'read') && canPerm('rules', 'create') && canPerm('rules', 'update'));
  let actionError = $state<unknown>(null);
  async function allow(name: string, span: Span, e: MouseEvent) {
    const btn = e.currentTarget as HTMLElement;
    const det = btn.closest('details');
    const opener = det?.querySelector<HTMLElement>('summary') ?? btn;
    const kb = e.detail === 0;
    try {
      actionError = null;
      const d: Done = await allowForAll(name, shown.map((v) => ({ value: v, label: label(v), configured: items.find((i) => i.value === v)?.configured })), span);
      det?.removeAttribute('open');
      showToast(d, { focus: kb, back: opener });
    } catch (err) {
      actionError = err;
    }
  }
  // The start of the shared span, when it is later than the window's: never a date out of range.
  const spanSince = $derived.by(() => {
    const r = result;
    if (!r || !(r.coveredFromUs > r.from * 1_000_000) || r.coveredFromUs > r.to * 1_000_000) return '';
    const d = new Date(r.coveredFromUs / 1000);
    return Number.isNaN(d.getTime()) ? '' : logDate(d.toISOString());
  });
  const why = $derived(
    result?.stoppedEarly === 'rows'
      ? 'a device had more blocked queries than are read for one comparison'
      : result?.stoppedEarly === 'time'
        ? 'reading the log took longer than a comparison may'
        : '',
  );
</script>

<div class="page-head">
  <h1>Compare devices<HelpButton id="compare-devices" /></h1>
  <a class="pill-link" href="#/queries" data-testid="compare-back">Back to the query log</a>
</div>

<form class="card filters" onsubmit={go}>
  <div class="fields">
    <div class="field wide-pick">
      <span>Devices<HelpButton id="query-log-clients" /></span>
      <Picker label="Devices to compare" testid="compare-picker" {items} bind:selected={sel} custom={typedClient} placeholder="Search devices by name or address" />
    </div>
    <label class="field">Window
      <select name="window" bind:value={from}>
        {#each WINDOWS as w (w.v)}<option value={w.v}>{w.l}</option>{/each}
      </select>
    </label>
    <span class="go"><button type="submit" class="primary" disabled={sel.length < 2 || sel.length > MAX_DEVICES}>Compare</button></span>
  </div>
  <p class="muted small">Pick two to {MAX_DEVICES} devices. Blocked queries only, from every node, newest first; a window is at most 7 days.</p>
</form>

<ErrorNote {error} />
<ErrorNote error={actionError} />

{#if urlDevices.length < 2}
  <p class="empty" data-testid="compare-pick">Pick two or more devices to see what each of them had blocked.</p>
{:else if loading && !result}
  <p class="muted">Loading…</p>
{:else if result}
  <section class="card" data-testid="compare-result">
    {#if result.stoppedEarly}
      <div class="notice warn small" role="status" data-testid="compare-stopped">
        The read stopped early: {why}. The counts are what was read, newest first, so they may be lower than the real ones. Choose a shorter window or fewer devices.
      </div>
    {/if}
    {#if result.unreadDevices?.length}
      <div class="notice warn small" data-testid="compare-unread">Nothing was read for {result.unreadDevices.map(label).join(', ')} before the time ran out, so its counts are 0 for no reason.</div>
    {/if}
    {#if spanSince}
      <div class="notice small" data-testid="compare-span">
        Every device is counted over the same span: queries since {spanSince}. A device that had more blocked queries than are read was read back only that far, so older queries of the others are left out.
      </div>
    {/if}
    {#if result.missingNodes?.length}
      <div class="notice warn small" data-testid="compare-missing">Not reached: {result.missingNodes.join(', ')}. Their queries are not counted.</div>
    {/if}
    {#if result.namesTruncated}
      <div class="notice small" data-testid="compare-truncated">Only the first {num(result.names.length)} names are shown.</div>
    {/if}
    {#if result.names.length === 0}
      <p class="empty">None of these devices had a query blocked in this window.</p>
    {:else}
      <p class="muted small" data-testid="compare-summary">
        {num(result.names.length)} blocked names{#if result.shared}, {num(result.shared)} blocked for all {result.devices.length} devices{/if} · {num(result.rowsRead)} blocked queries read
      </p>
      <div class="table-wrap">
        <table class="log" data-testid="compare-table">
          <thead>
            <tr>
              <th>Name</th>
              {#each result.devices as d (d.client)}<th class="num" scope="col">{label(d.client)}{#if d.stopped}<span class="badge warn" title="Stopped early for this device">partial</span>{/if}</th>{/each}
              <th>Blocked by</th>
              {#if canAllow}<th></th>{/if}
            </tr>
          </thead>
          <tbody>
            {#each result.names as n (n.name)}
              <tr data-testid="compare-row" data-name={n.name} data-all={n.all}>
                <td class="mono name">{n.name}{#if n.all} <span class="badge warn" data-testid="compare-all" title="Blocked for every device compared">all {result.devices.length}</span>{/if}</td>
                {#each n.counts as c, i (i)}<td class="num" data-testid="compare-count">{#if c}{num(c)}{:else}<span class="muted">–</span>{/if}</td>{/each}
                <td class="small">
                  {#each n.blocks as b (`${b.list}/${b.rule}`)}
                    <div>{b.list ?? '–'}{#if b.rule} <span class="muted">{b.rule}</span>{/if}{#if n.blocks.length > 1} <span class="muted">({num(b.count)})</span>{/if}</div>
                  {/each}
                </td>
                {#if canAllow}
                  <td class="nowrap">
                    <details class="allow">
                      <summary aria-label={`Allow for all of them: ${n.name}`}>Allow for all of them</summary>
                      <div class="spans" role="group" aria-label={`How long to allow ${n.name}`}>
                        {#each SPANS as s (s.v)}
                          <button type="button" aria-label={`${s.l}: allow ${n.name} for all of them`} onclick={(e) => allow(n.name, s.v, e)}>{s.l}</button>
                        {/each}
                      </div>
                    </details>
                  </td>
                {/if}
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
    <p class="muted small foot" data-testid="compare-scanned">Searched {num(result.scanned.blocksRead)} of {num(result.scanned.blocksTotal)} blocks in {num(result.scanned.segments)} hourly files.</p>
  </section>
{/if}

<style>
  .filters {
    display: grid;
    gap: 8px;
  }
  .fields {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: flex-end;
  }
  .wide-pick {
    flex: 2 1 320px;
    min-width: 260px;
  }
  .go {
    display: inline-flex;
    margin-left: auto;
  }
  .name {
    word-break: break-all;
    min-width: 160px;
  }
  .nowrap {
    white-space: nowrap;
  }
  .allow summary {
    cursor: pointer;
    color: var(--accent);
  }
  .spans {
    display: flex;
    gap: 6px;
    margin-top: 4px;
  }
  .foot {
    margin-top: 10px;
  }
</style>
