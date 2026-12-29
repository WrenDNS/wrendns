<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: DSC-920, DSC-921 (T31.12; design section 7.1) - the CI list with server-side sort,
  // filter, cursor pagination, and search (an IP address searches records under a separate panel,
  // never as a CI identity key).
  import { ApiError, getJson, when, type CiListResponse, type Status } from './api';
  import HelpButton from './HelpButton.svelte';

  let { status }: { status: Status } = $props();

  let q = $state('');
  let category = $state('');
  let ciClass = $state('');
  let location = $state('');
  let source = $state('');
  let stateFilter = $state('active');
  let badge = $state('all');
  let sort = $state('name');
  let dir = $state<'asc' | 'desc'>('asc');
  let cursor = $state(0);
  let data = $state<CiListResponse | null>(null);
  let loading = $state(false);
  let err = $state('');

  function buildUrl(nextCursor = cursor): string {
    const p = new URLSearchParams();
    if (q.trim()) p.set('q', q.trim());
    if (category) p.set('category', category);
    if (ciClass) p.set('class', ciClass);
    if (location) p.set('location', location);
    if (source) p.set('source', source);
    if (stateFilter) p.set('state', stateFilter);
    if (badge && badge !== 'all') p.set('badge', badge);
    p.set('sort', sort);
    p.set('dir', dir);
    p.set('limit', '50');
    if (nextCursor > 0) p.set('cursor', String(nextCursor));
    return `/api/v1/cis?${p.toString()}`;
  }

  async function load(resetCursor = false) {
    if (resetCursor) cursor = 0;
    loading = true;
    err = '';
    try {
      data = await getJson<CiListResponse>(buildUrl(resetCursor ? 0 : cursor));
    } catch (e) {
      err = e instanceof ApiError ? e.message : String(e);
    } finally {
      loading = false;
    }
  }

  function resetFilters() {
    q = '';
    category = '';
    ciClass = '';
    location = '';
    source = '';
    stateFilter = 'active';
    badge = 'all';
    sort = 'name';
    dir = 'asc';
    load(true);
  }

  $effect(() => {
    void status.cis;
    load(true);
  });
</script>

<section class="page" data-testid="cmdb-cis-page">
  <div class="title-row">
    <h1>Configuration items</h1>
    <HelpButton id="cmdb-companion-cis" />
  </div>

  <div class="card">
    <form
      onsubmit={(e) => {
        e.preventDefault();
        load(true);
      }}
    >
      <div class="filters">
        <div class="field">
          <label for="ci-search">Search name, uid, MAC, serial, FQDN, or IP</label>
          <input id="ci-search" type="search" bind:value={q} placeholder="e.g. switch-1 or 192.0.2.10" data-testid="cmdb-ci-search" />
        </div>
        <div class="field">
          <label for="ci-cat">Category</label>
          <select id="ci-cat" bind:value={category} onchange={() => load(true)} data-testid="cmdb-ci-category">
            <option value="">All</option>
            {#each data?.facets.categories ?? [] as c}
              <option value={c}>{c}</option>
            {/each}
          </select>
        </div>
        <div class="field">
          <label for="ci-class">Class</label>
          <select id="ci-class" bind:value={ciClass} onchange={() => load(true)} data-testid="cmdb-ci-class">
            <option value="">All</option>
            {#each data?.facets.classes ?? [] as c}
              <option value={c}>{c}</option>
            {/each}
          </select>
        </div>
        <div class="field">
          <label for="ci-loc">Location</label>
          <select id="ci-loc" bind:value={location} onchange={() => load(true)} data-testid="cmdb-ci-location">
            <option value="">All</option>
            {#each data?.facets.locations ?? [] as l}
              <option value={l}>{l}</option>
            {/each}
          </select>
        </div>
        <div class="field">
          <label for="ci-src">Source</label>
          <select id="ci-src" bind:value={source} onchange={() => load(true)} data-testid="cmdb-ci-source">
            <option value="">All</option>
            {#each data?.facets.sources ?? [] as s}
              <option value={s}>{s}</option>
            {/each}
          </select>
        </div>
        <div class="field">
          <label for="ci-state">State</label>
          <select id="ci-state" bind:value={stateFilter} onchange={() => load(true)} data-testid="cmdb-ci-state">
            <option value="active">Active</option>
            <option value="retired">Retired</option>
            <option value="all">All</option>
          </select>
        </div>
        <div class="field">
          <label for="ci-badge">Badge</label>
          <select id="ci-badge" bind:value={badge} onchange={() => load(true)} data-testid="cmdb-ci-badge">
            <option value="all">All</option>
            <option value="conflict">Conflict</option>
            <option value="fallback">Fallback</option>
            <option value="macd">Open MACD</option>
            <option value="flagged">Unexpected change</option>
            <option value="protected">Protected</option>
            <option value="quarantine">Quarantine</option>
            <option value="review">In review</option>
            <option value="randomised">Randomised MAC</option>
            <option value="confirmed">Confirmed</option>
          </select>
        </div>
        <div class="field">
          <label for="ci-sort">Sort by</label>
          <select id="ci-sort" bind:value={sort} onchange={() => load(true)} data-testid="cmdb-ci-sort">
            <option value="name">Name</option>
            <option value="class">Class</option>
            <option value="location">Location</option>
            <option value="last_seen">Last seen</option>
            <option value="sources">Sources</option>
            <option value="created">Created</option>
            <option value="uid">UID</option>
          </select>
        </div>
        <div class="field">
          <label for="ci-dir">Order</label>
          <select id="ci-dir" bind:value={dir} onchange={() => load(true)} data-testid="cmdb-ci-dir">
            <option value="asc">Ascending</option>
            <option value="desc">Descending</option>
          </select>
        </div>
      </div>
      <div class="actions">
        <button type="submit" class="primary" disabled={loading} data-testid="cmdb-ci-apply">Search</button>
        <button type="button" onclick={resetFilters} disabled={loading}>Reset</button>
        {#if data}
          <span class="muted small" data-testid="cmdb-ci-total">
            {#if data.address_query}
              Address {data.address_query}: {data.address_matches.length} source record(s)
            {:else}
              {data.total} configuration item(s)
            {/if}
          </span>
        {/if}
      </div>
    </form>
  </div>

  {#if err}
    <p class="notice bad" role="alert">{err}</p>
  {/if}

  {#if data?.address_query}
    <div class="card" data-testid="cmdb-address-matches">
      <h2>Records seen with address <code>{data.address_query}</code></h2>
      <p class="muted small">Addresses are evidence for review only — never an identity key. Matching records are listed below, not auto-linked.</p>
      {#if !data.address_matches.length}
        <p class="muted">No stored record holds that address.</p>
      {:else}
        <div class="ci-list">
          {#each data.address_matches as m}
            <div class="list-card">
              <div class="list-head">
                <strong>
                  {#if m.redacted}
                    Desktop app report (hidden for Viewer)
                  {:else}
                    {m.name ?? m.source_record_id}
                  {/if}
                </strong>
                <span class="badge">{m.source_system}</span>
              </div>
              <div class="list-meta">
                <span><code>{m.source_instance}</code> / <code>{m.source_record_id}</code></span>
                <span>Class {m.address_class}</span>
                {#if m.location}<span>Location {m.location}</span>{/if}
                <span>Last seen {when(m.last_seen)}</span>
                {#if m.uid}
                  <a href={`#/ci/${encodeURIComponent(m.uid)}`}>Open CI</a>
                {:else}
                  <span class="badge warn">Unlinked</span>
                {/if}
              </div>
            </div>
          {/each}
        </div>
      {/if}
    </div>
  {:else if data}
    {#if !data.items.length}
      <div class="card">
        <p class="muted" data-testid="cmdb-cis-empty">No configuration items match these filters.</p>
      </div>
    {:else}
      <div class="ci-list" data-testid="cmdb-ci-list">
        {#each data.items as ci (ci.uid)}
          <div class="list-card" data-testid="cmdb-ci-row">
            <div class="list-head">
              <a href={`#/ci/${encodeURIComponent(ci.uid)}`}><strong>{ci.name}</strong></a>
              <div class="badges">
                <span class="badge">{ci.class}</span>
                {#if ci.location}<span class="badge accent">{ci.location}</span>{/if}
                {#if ci.conflict_count > 0}<span class="badge warn">Conflict ({ci.conflict_count})</span>{/if}
                {#if ci.fallback_count > 0}<span class="badge">Fallback ({ci.fallback_count})</span>{/if}
                {#if ci.macd_open > 0}<span class="badge accent" data-testid="cmdb-ci-badge-macd">MACD ({ci.macd_open})</span>{/if}
                {#if ci.unexpected_flags > 0}<span class="badge bad" data-testid="cmdb-ci-badge-flagged">Unexpected ({ci.unexpected_flags})</span>{/if}
                {#if ci.protected}<span class="badge accent">Protected</span>{/if}
                {#if ci.quarantine_open > 0 || ci.held_count > 0}<span class="badge bad">Quarantine</span>{/if}
                {#if ci.review_open > 0}<span class="badge warn">Review ({ci.review_open})</span>{/if}
                {#if ci.randomised}<span class="badge">Randomised</span>{/if}
                {#if ci.confirmed_name || ci.confirmed_class}<span class="badge ok">Confirmed</span>{/if}
                {#if ci.state !== 'active'}<span class="badge">{ci.state}</span>{/if}
              </div>
            </div>
            <div class="list-meta">
              <span><code>{ci.uid}</code></span>
              <span>{ci.category}</span>
              {#if ci.manufacturer || ci.model}<span>{[ci.manufacturer, ci.model].filter(Boolean).join(' ')}</span>{/if}
              <span>{ci.source_count} source(s){ci.sources.length ? `: ${ci.sources.join(', ')}` : ''}</span>
              <span>Last seen {when(ci.last_seen)}</span>
            </div>
          </div>
        {/each}
      </div>
      {#if cursor > 0 || data.next_cursor !== null}
        <div class="actions">
          <button
            type="button"
            disabled={cursor === 0 || loading}
            onclick={() => {
              cursor = Math.max(0, cursor - 50);
              load(false);
            }}>Previous</button>
          <button
            type="button"
            disabled={data.next_cursor === null || loading}
            onclick={() => {
              if (data?.next_cursor !== null && data?.next_cursor !== undefined) {
                cursor = data.next_cursor;
                load(false);
              }
            }}>Next</button>
        </div>
      {/if}
    {/if}
  {:else if loading}
    <p class="muted" role="status">Loading configuration items…</p>
  {/if}
</section>
