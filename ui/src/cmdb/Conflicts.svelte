<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: DSC-904 (T31.14; ADR-1004 §6) - the Conflicts page: lists single-attribute conflicts
  // between fresh non-wren_app sources and polled source_silent findings (> 24 h). Actions:
  // Accept (pin differing source), Keep (mute with optional expiry in hours), Unmute, and Raise a MACD.
  import { untrack } from 'svelte';
  import {
    ApiError,
    ageLabel,
    deleteJson,
    getJson,
    newIdemKey,
    postJson,
    when,
    type ConflictItem,
    type ConflictsResponse,
    type Status,
  } from './api';
  import HelpButton from './HelpButton.svelte';

  let { status, onchange }: { status: Status; onchange: () => void } = $props();
  const canWrite = $derived(status.you.role === 'operator' || status.you.role === 'admin');
  const isAdmin = $derived(status.you.role === 'admin');

  let stateFilter = $state<'open' | 'muted' | 'all'>('open');
  let attrFilter = $state('');
  let typeFilter = $state('');
  let srcFilter = $state('');
  let data = $state<ConflictsResponse | null>(null);
  let loading = $state(false);
  let err = $state('');
  let msg = $state('');
  let msgBad = $state(false);
  let busyKey = $state('');
  let keepHours = $state<Record<string, string>>({});
  let reason = $state('');

  function itemKey(c: ConflictItem): string {
    return `${c.uid}\u241f${c.attribute}`;
  }

  function buildUrl(cursor: number): string {
    const p = new URLSearchParams();
    p.set('state', stateFilter);
    if (attrFilter) p.set('attribute', attrFilter);
    if (typeFilter) p.set('ci_type', typeFilter);
    if (srcFilter) p.set('source', srcFilter);
    if (cursor > 0) p.set('cursor', String(cursor));
    return `/api/v1/conflicts?${p.toString()}`;
  }

  let loadSeq = 0;
  // A filter changed, and its first page is not here yet: the rows on the page are another filter's.
  let fresh = false;

  // Adds the next page. A row can move between two reads, so a row already shown is not repeated.
  async function nextPage(d: ConflictsResponse): Promise<ConflictsResponse> {
    const page = await getJson<ConflictsResponse>(buildUrl(d.next_cursor ?? 0));
    const shown = new Set(d.items.map(itemKey));
    return { ...page, items: [...d.items, ...page.items.filter((c) => !shown.has(itemKey(c)))] };
  }

  async function run(fetcher: () => Promise<ConflictsResponse>) {
    const seq = ++loadSeq;
    loading = true;
    err = '';
    try {
      const d = await fetcher();
      if (seq === loadSeq) {
        data = d;
        fresh = false;
      }
    } catch (e) {
      if (seq === loadSeq) err = e instanceof ApiError ? e.message : String(e);
    } finally {
      if (seq === loadSeq) loading = false;
    }
  }

  function load() {
    fresh = true;
    return run(() => getJson<ConflictsResponse>(buildUrl(0)));
  }

  function loadMore() {
    const d = data;
    if (d && d.next_cursor !== null) return run(() => nextPage(d));
  }

  // After an action: read again, as far down as the list was open.
  function reload() {
    const want = fresh ? 0 : (data?.items.length ?? 0);
    return run(async () => {
      let d = await getJson<ConflictsResponse>(buildUrl(0));
      while (d.next_cursor !== null && d.items.length < want) d = await nextPage(d);
      return d;
    });
  }

  $effect(() => {
    void status.conflicts_open;
    untrack(reload);
  });

  function editable(c: ConflictItem): boolean {
    return isAdmin || (canWrite && !c.protected);
  }

  async function accept(c: ConflictItem, source: string) {
    busyKey = `${itemKey(c)}:accept:${source}`;
    msg = '';
    msgBad = false;
    try {
      await postJson(
        `/api/v1/conflicts/${encodeURIComponent(c.uid)}/${encodeURIComponent(c.attribute)}/accept`,
        { source, reason: reason.trim() || 'accepted in Conflicts UI' },
        newIdemKey(),
      );
      msg = `Pinned ${source} for ${c.ci_name} (${c.attribute}).`;
      await reload();
      onchange();
    } catch (e) {
      msgBad = true;
      msg = e instanceof ApiError ? e.message : String(e);
    } finally {
      busyKey = '';
    }
  }

  async function keep(c: ConflictItem) {
    const k = itemKey(c);
    busyKey = `${k}:keep`;
    msg = '';
    msgBad = false;
    const rawHours = (keepHours[k] ?? '').trim();
    const body: Record<string, unknown> = {
      reason: reason.trim() || 'kept in Conflicts UI',
    };
    if (rawHours) {
      const h = Number(rawHours);
      if (!Number.isFinite(h) || h < 1 || !Number.isInteger(h)) {
        msgBad = true;
        msg = 'Expiry hours must be a positive whole number.';
        busyKey = '';
        return;
      }
      body.expires_in_hours = h;
    }
    try {
      await postJson(
        `/api/v1/conflicts/${encodeURIComponent(c.uid)}/${encodeURIComponent(c.attribute)}/keep`,
        body,
        newIdemKey(),
      );
      msg = rawHours
        ? `Muted ${c.ci_name} (${c.attribute}) for ${rawHours} hour(s).`
        : `Muted ${c.ci_name} (${c.attribute}).`;
      await reload();
      onchange();
    } catch (e) {
      msgBad = true;
      msg = e instanceof ApiError ? e.message : String(e);
    } finally {
      busyKey = '';
    }
  }

  async function unmute(c: ConflictItem) {
    busyKey = `${itemKey(c)}:unmute`;
    msg = '';
    msgBad = false;
    try {
      await deleteJson(
        `/api/v1/conflicts/${encodeURIComponent(c.uid)}/${encodeURIComponent(c.attribute)}/keep`,
        {},
      );
      msg = `Unmuted ${c.ci_name} (${c.attribute}).`;
      await reload();
      onchange();
    } catch (e) {
      msgBad = true;
      msg = e instanceof ApiError ? e.message : String(e);
    } finally {
      busyKey = '';
    }
  }

  async function raiseMacd(c: ConflictItem) {
    busyKey = `${itemKey(c)}:macd`;
    msg = '';
    msgBad = false;
    const first = c.differing[0];
    try {
      const res = await postJson<{ id: number }>(
        `/api/v1/conflicts/${encodeURIComponent(c.uid)}/${encodeURIComponent(c.attribute)}/macd`,
        {
          to_value: first?.value ?? null,
          source: first?.source ?? c.definitive_source,
          reason: reason.trim() || 'raised from Conflicts UI',
        },
        newIdemKey(),
      );
      msg = `Raised MACD request #${res.id} for ${c.ci_name} (${c.attribute}).`;
      await reload();
      onchange();
    } catch (e) {
      msgBad = true;
      msg = e instanceof ApiError ? e.message : String(e);
    } finally {
      busyKey = '';
    }
  }
</script>

<section class="page" data-testid="cmdb-conflicts-page">
  <div class="title-row">
    <h1>Conflicts</h1>
    <HelpButton id="cmdb-companion-conflicts" />
  </div>

  {#if err}<p class="notice bad" role="alert">{err}</p>{/if}
  {#if msg}<p class={msgBad ? 'notice bad' : 'notice ok'} role={msgBad ? 'alert' : 'status'} data-testid="cmdb-conflict-msg">{msg}</p>{/if}

  {#if data && data.silent_findings.length > 0}
    <div class="card" data-testid="cmdb-silent-findings">
      <h2>Silent sources (&gt; 24 h)</h2>
      <p class="muted small">These polled source instances have not reported in over 24 hours (<code>source_silent</code> finding, not a MACD).</p>
      <div class="ci-list">
        {#each data.silent_findings as f (f.source_system + f.source_instance)}
          <div class="list-card">
            <div class="list-head">
              <strong>{f.source_system}{#if f.source_instance}:<code>{f.source_instance}</code>{/if}</strong>
              <span class="badge warn">source_silent · {ageLabel(f.silent_secs)}</span>
            </div>
            <div class="list-meta">
              <span>Last seen {when(f.last_seen)}</span>
            </div>
          </div>
        {/each}
      </div>
    </div>
  {/if}

  <div class="card">
    <div class="filters">
      <div class="field">
        <label for="conf-state">State</label>
        <select id="conf-state" bind:value={stateFilter} onchange={load} data-testid="cmdb-conflict-state">
          <option value="open">Open</option>
          <option value="muted">Muted</option>
          <option value="all">All</option>
        </select>
      </div>
      <div class="field">
        <label for="conf-attr">Attribute</label>
        <select id="conf-attr" bind:value={attrFilter} onchange={load}>
          <option value="">All</option>
          {#each data?.facets.attributes ?? [] as a}<option value={a}>{a}</option>{/each}
        </select>
      </div>
      <div class="field">
        <label for="conf-type">CI type</label>
        <select id="conf-type" bind:value={typeFilter} onchange={load}>
          <option value="">All</option>
          {#each data?.facets.ci_types ?? [] as t}<option value={t}>{t}</option>{/each}
        </select>
      </div>
      <div class="field">
        <label for="conf-src">Source</label>
        <select id="conf-src" bind:value={srcFilter} onchange={load}>
          <option value="">All</option>
          {#each data?.facets.sources ?? [] as s}<option value={s}>{s}</option>{/each}
        </select>
      </div>
    </div>
    {#if canWrite}
      <div class="field" style="margin-bottom: var(--space-2);">
        <label for="conf-reason">Reason (recorded on Accept, Keep, or MACD)</label>
        <input id="conf-reason" type="text" bind:value={reason} placeholder="Optional explanation" />
      </div>
    {/if}
    {#if data}
      <p class="small muted">
        {data.total_open} open · {data.total_muted} muted (cap {data.mute_cap})
      </p>
    {/if}
  </div>

  {#if loading && !data}
    <p class="muted" role="status">Loading conflicts…</p>
  {:else if data && !data.items.length}
    <div class="card">
      <p class="muted" data-testid="cmdb-conflicts-empty">No conflicts match these filters.</p>
    </div>
  {:else if data}
    <p class="small muted" data-testid="cmdb-conflicts-shown">Showing {data.items.length} of {data.total}</p>
    <div class="ci-list" data-testid="cmdb-conflicts-list">
      {#each data.items as c (itemKey(c))}
        {@const k = itemKey(c)}
        <div class="list-card" data-testid="cmdb-conflict-item">
          <div class="list-head">
            <div>
              <a href={`#/ci/${encodeURIComponent(c.uid)}`}><strong>{c.ci_name}</strong></a>
              <span class="muted"> · <code>{c.attribute}</code></span>
            </div>
            <div class="badges">
              <span class="badge">{c.ci_type}</span>
              <span class="badge warn">{ageLabel(c.age_secs)}</span>
              {#if c.protected}<span class="badge bad">Protected</span>{/if}
              {#if c.muted}<span class="badge">Muted</span>{/if}
              {#if c.open_macd}<a href="#/changes" class="badge accent" data-testid="cmdb-conflict-macd-badge">MACD #{c.open_macd.id} {c.open_macd.state}</a>{/if}
            </div>
          </div>

          <dl class="kv" style="margin-top: var(--space-2); margin-bottom: var(--space-2);">
            <dt>Definitive ({c.definitive_source})</dt>
            <dd><strong>{c.definitive_value}</strong></dd>
            {#each c.differing as d (d.source + d.norm)}
              <dt>Differs ({d.source})</dt>
              <dd>
                <span>{d.value}</span>
                <span class="muted small"> · {when(d.last_seen)}</span>
                {#if editable(c)}
                  <button
                    type="button"
                    class="small"
                    style="margin-left: var(--space-2);"
                    disabled={busyKey !== ''}
                    onclick={() => accept(c, d.source)}
                    data-testid="cmdb-conflict-accept">Accept</button>
                {/if}
              </dd>
            {/each}
          </dl>

          {#if c.muted}
            <p class="small muted">
              Muted by {c.muted.created_by}
              {#if c.muted.expires_at} until {when(c.muted.expires_at)}{:else} (no expiry){/if}
              {#if c.muted.reason} — {c.muted.reason}{/if}
            </p>
          {/if}

          {#if canWrite}
            <div class="inline-form">
              {#if c.muted}
                <button
                  type="button"
                  disabled={busyKey !== ''}
                  onclick={() => unmute(c)}>Unmute</button>
              {:else}
                <div class="field" style="max-width: 10rem;">
                  <label for={`keep-h-${c.uid}-${c.attribute}`}>Keep for (hours, optional)</label>
                  <input
                    id={`keep-h-${c.uid}-${c.attribute}`}
                    type="number"
                    min="1"
                    step="1"
                    placeholder="No expiry"
                    value={keepHours[k] ?? ''}
                    oninput={(e) => (keepHours = { ...keepHours, [k]: (e.currentTarget as HTMLInputElement).value })}
                    data-testid="cmdb-conflict-keep-hours"
                  />
                </div>
                <button
                  type="button"
                  disabled={busyKey !== ''}
                  onclick={() => keep(c)}
                  data-testid="cmdb-conflict-keep">Keep</button>
              {/if}
              <button
                type="button"
                disabled={busyKey !== ''}
                onclick={() => raiseMacd(c)}
                data-testid="cmdb-conflict-macd">{c.open_macd ? `MACD #${c.open_macd.id} open` : 'Raise a MACD'}</button>
            </div>
          {/if}
        </div>
      {/each}
    </div>
    {#if data.next_cursor !== null}
      <div class="actions">
        <button type="button" disabled={loading} onclick={loadMore} data-testid="cmdb-conflicts-more">Load more</button>
      </div>
    {/if}
  {/if}
</section>
