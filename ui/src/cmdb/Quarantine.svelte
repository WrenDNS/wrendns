<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: DSC-921 (T31.12; design section 5.7) - the quarantine page: held records whose identity
  // serial, manufacturer, or model conflicted after matching, with accept replacement, split, and
  // reject actions.
  import {
    ApiError,
    getJson,
    newIdemKey,
    postJson,
    when,
    type QuarantineItem,
    type QuarantineListResponse,
    type Status,
  } from './api';
  import HelpButton from './HelpButton.svelte';

  let { status, onchange }: { status: Status; onchange: () => void } = $props();
  const canWrite = $derived(status.you.role === 'operator' || status.you.role === 'admin');

  let stateFilter = $state('open');
  let data = $state<QuarantineListResponse | null>(null);
  let loading = $state(false);
  let err = $state('');
  let msg = $state('');
  let msgBad = $state(false);
  let busy = $state(false);

  async function load() {
    loading = true;
    err = '';
    try {
      data = await getJson<QuarantineListResponse>(`/api/v1/quarantine?state=${encodeURIComponent(stateFilter)}&limit=100`);
    } catch (e) {
      err = e instanceof ApiError ? e.message : String(e);
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void status.quarantine_open;
    load();
  });

  async function resolve(item: QuarantineItem, action: 'accept_replacement' | 'split' | 'reject') {
    busy = true;
    msg = '';
    msgBad = false;
    try {
      const res = await postJson<{ new_uid?: string }>(`/api/v1/quarantine/${item.id}/resolve`, { action, reason: `${action} in UI`, dry_run: false }, newIdemKey());
      msg = action === 'split' && res.new_uid
        ? `Split quarantined record into new CI ${res.new_uid}.`
        : `Applied ${action} to quarantine #${item.id}.`;
      await load();
      onchange();
    } catch (e) {
      msgBad = true;
      msg = e instanceof ApiError ? e.message : String(e);
    } finally {
      busy = false;
    }
  }
</script>

<section class="page" data-testid="cmdb-quarantine-page">
  <div class="title-row">
    <h1>Quarantine</h1>
    <HelpButton id="cmdb-companion-quarantine" />
  </div>

  {#if data && (data.overflow > 0 || data.total_open >= data.cap)}
    <p class="notice warn" role="status">
      Quarantine is at capacity ({data.total_open} / {data.cap} open; {data.overflow} overflowed and counted).
    </p>
  {/if}

  <div class="card">
    <div class="actions" style="margin-bottom: 0;">
      <div class="field" style="max-width: 12rem;">
        <label for="q-state">State</label>
        <select id="q-state" bind:value={stateFilter} onchange={load}>
          <option value="open">Open</option>
          <option value="accept_replacement">Accepted</option>
          <option value="split">Split</option>
          <option value="reject">Rejected</option>
          <option value="all">All</option>
        </select>
      </div>
      <button type="button" onclick={load} disabled={loading}>Refresh</button>
      {#if data}<span class="muted small">{data.total_open} open</span>{/if}
    </div>
  </div>

  {#if err}<p class="notice bad" role="alert">{err}</p>{/if}
  {#if msg}<p class={msgBad ? 'notice bad' : 'notice ok'} role={msgBad ? 'alert' : 'status'} data-testid="cmdb-quarantine-msg">{msg}</p>{/if}

  {#if data && !data.items.length}
    <div class="card"><p class="muted" data-testid="cmdb-quarantine-empty">No quarantined records.</p></div>
  {:else if data}
    <div class="ci-list" data-testid="cmdb-quarantine-list">
      {#each data.items as q (q.id)}
        <div class="list-card" data-testid="cmdb-quarantine-item">
          <div class="list-head">
            <a href={`#/ci/${encodeURIComponent(q.uid)}`}><strong>{q.ci_name ?? q.uid}</strong></a>
            <div class="badges">
              <span class="badge bad">{q.conflict_kind}</span>
              <span class="badge">{q.state}</span>
            </div>
          </div>
          <div class="attr-row diff">
            <span class="attr-k">Existing</span>
            <span><code>{q.existing_value}</code></span>
          </div>
          <div class="attr-row diff">
            <span class="attr-k">Incoming</span>
            <span><code>{q.incoming_value}</code></span>
          </div>
          <div class="list-meta">
            <span>{q.source_system} <code>{q.source_instance}</code> / <code>{q.source_record_id}</code></span>
            <span>First {when(q.first_seen)} · Last {when(q.last_seen)}</span>
          </div>
          {#if q.state === 'open' && canWrite}
            <div class="actions" style="margin-top: var(--space-2); margin-bottom: 0;">
              <button type="button" class="primary" disabled={busy} onclick={() => resolve(q, 'accept_replacement')}>Accept replacement</button>
              <button type="button" disabled={busy} onclick={() => resolve(q, 'split')}>Split into new CI</button>
              <button type="button" class="danger" disabled={busy} onclick={() => resolve(q, 'reject')}>Reject record</button>
            </div>
          {/if}
        </div>
      {/each}
    </div>
  {/if}
</section>
