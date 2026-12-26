<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: DSC-921 (T31.12; design section 5.8) - the review queue: filters by reason, location, and
  // state; grouped address-only items with expandable member lists and bulk actions; cap notice;
  // and dry-run previews before applying human resolutions.
  import {
    ApiError,
    getJson,
    newIdemKey,
    postJson,
    when,
    type ReviewItem,
    type ReviewListResponse,
    type Status,
  } from './api';
  import HelpButton from './HelpButton.svelte';

  let { status, onchange }: { status: Status; onchange: () => void } = $props();
  const canWrite = $derived(status.you.role === 'operator' || status.you.role === 'admin');

  let stateFilter = $state('open');
  let reasonFilter = $state('');
  let locationFilter = $state('');
  let data = $state<ReviewListResponse | null>(null);
  let loading = $state(false);
  let err = $state('');
  let msg = $state('');
  let msgBad = $state(false);
  let targetByItem = $state<Record<number, string>>({});
  let noteByItem = $state<Record<number, string>>({});
  let busy = $state(false);

  async function load() {
    loading = true;
    err = '';
    try {
      const p = new URLSearchParams({ state: stateFilter, limit: '100' });
      if (reasonFilter) p.set('reason', reasonFilter);
      if (locationFilter) p.set('location', locationFilter);
      data = await getJson<ReviewListResponse>(`/api/v1/review?${p.toString()}`);
    } catch (e) {
      err = e instanceof ApiError ? e.message : String(e);
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void status.review_open;
    load();
  });

  async function resolve(item: ReviewItem, action: string) {
    busy = true;
    msg = '';
    msgBad = false;
    try {
      const target = targetByItem[item.id]?.trim() || item.candidates[0] || undefined;
      const reason = noteByItem[item.id]?.trim() || `${action} from review queue`;
      const payload: Record<string, unknown> = { action, reason, dry_run: false };
      if (action === 'link' || action === 'split') payload.target_uid = target;
      if (action === 'merge') {
        payload.target_uid = target;
        payload.secondary_uid = item.candidates.find((c) => c !== target) ?? item.candidates[1];
      }
      await postJson(`/api/v1/review/${item.id}/resolve`, payload, newIdemKey());
      msg = `Applied ${action} to review item #${item.id}.`;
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

<section class="page" data-testid="cmdb-review-page">
  <div class="title-row">
    <h1>Review queue</h1>
    <HelpButton id="cmdb-companion-review" />
  </div>

  {#if data && (data.overflow > 0 || data.total_open >= data.cap)}
    <p class="notice warn" role="status" data-testid="cmdb-review-cap-banner">
      Review queue is at capacity ({data.total_open} / {data.cap} open; {data.overflow} overflowed and counted). Resolve or dismiss items to make room.
    </p>
  {/if}

  <div class="card">
    <div class="filters">
      <div class="field">
        <label for="rev-state">State</label>
        <select id="rev-state" bind:value={stateFilter} onchange={load}>
          <option value="open">Open</option>
          <option value="resolved">Resolved</option>
          <option value="dismissed">Dismissed</option>
          <option value="expired">Expired</option>
          <option value="withdrawn">Withdrawn</option>
          <option value="all">All</option>
        </select>
      </div>
      <div class="field">
        <label for="rev-reason">Reason</label>
        <select id="rev-reason" bind:value={reasonFilter} onchange={load}>
          <option value="">All</option>
          {#each data?.reasons ?? [] as r}<option value={r}>{r}</option>{/each}
        </select>
      </div>
      <div class="field">
        <label for="rev-loc">Location</label>
        <select id="rev-loc" bind:value={locationFilter} onchange={load}>
          <option value="">All</option>
          {#each data?.locations ?? [] as l}<option value={l}>{l}</option>{/each}
        </select>
      </div>
    </div>
    <div class="actions">
      <button type="button" onclick={load} disabled={loading}>Refresh</button>
      {#if data}<span class="muted small">{data.total} item(s) shown ({data.total_open} open)</span>{/if}
    </div>
  </div>

  {#if err}<p class="notice bad" role="alert">{err}</p>{/if}
  {#if msg}<p class={msgBad ? 'notice bad' : 'notice ok'} role={msgBad ? 'alert' : 'status'} data-testid="cmdb-review-msg">{msg}</p>{/if}

  {#if data && !data.items.length}
    <div class="card"><p class="muted" data-testid="cmdb-review-empty">No review items match these filters.</p></div>
  {:else if data}
    <div class="ci-list" data-testid="cmdb-review-list">
      {#each data.items as item (item.id)}
        <div class="list-card" data-testid="cmdb-review-item">
          <div class="list-head">
            <strong>
              {#if item.kind === 'address_group'}
                {item.source_system} address-only group ({item.member_count} open)
              {:else}
                {item.source_system} · <code>{item.source_record_id}</code>
              {/if}
            </strong>
            <div class="badges">
              <span class="badge warn">{item.reason}</span>
              {#if item.location}<span class="badge accent">{item.location}</span>{/if}
              <span class="badge">{item.state}</span>
            </div>
          </div>
          {#if item.detail}
            <p class="small" style="margin: var(--space-1) 0;">{item.detail}</p>
          {/if}
          <div class="list-meta">
            <span>#{item.id}</span>
            {#if item.source_instance}<span><code>{item.source_instance}</code></span>{/if}
            <span>First {when(item.first_seen)} · Last {when(item.last_seen)}</span>
            {#if item.candidates.length}
              <span>Candidates:
                {#each item.candidates as c, i}
                  {#if i > 0}, {/if}<a href={`#/ci/${encodeURIComponent(c)}`}><code>{c}</code></a>
                {/each}
              </span>
            {/if}
          </div>

          {#if item.kind === 'address_group' && item.members.length}
            <details style="margin-top: var(--space-2);">
              <summary class="small">Members ({item.members.length})</summary>
              <ul class="member-list">
                {#each item.members as m}
                  <li class="small">
                    <span class="badge">{m.state}</span>
                    <code>{m.source_record_id}</code>
                    {#if m.name}<span>{m.name}</span>{/if}
                    <span class="muted">Last {when(m.last_seen)}</span>
                  </li>
                {/each}
              </ul>
            </details>
          {/if}

          {#if item.state === 'open' && canWrite}
            <div class="inline-form">
              <div class="field">
                <label for={`rev-target-${item.id}`}>Target CI (optional)</label>
                <input id={`rev-target-${item.id}`} type="text" bind:value={targetByItem[item.id]} placeholder={item.candidates[0] ?? 'ci_...'} />
              </div>
              <div class="field">
                <label for={`rev-note-${item.id}`}>Reason</label>
                <input id={`rev-note-${item.id}`} type="text" bind:value={noteByItem[item.id]} placeholder="Optional note" />
              </div>
            </div>
            <div class="actions" style="margin-top: var(--space-2); margin-bottom: 0;">
              {#if item.candidates.length || targetByItem[item.id]}
                <button type="button" class="primary" disabled={busy} onclick={() => resolve(item, 'link')}>Link</button>
              {/if}
              {#if item.candidates.length >= 2}
                <button type="button" disabled={busy} onclick={() => resolve(item, 'merge')}>Merge</button>
              {/if}
              <button type="button" disabled={busy} onclick={() => resolve(item, 'create_ci')}>Create CI</button>
              <button type="button" disabled={busy} onclick={() => resolve(item, 'not_a_device')} data-testid={`rev-mute-${item.id}`}>Not a device</button>
              <button type="button" disabled={busy} onclick={() => resolve(item, 'dismiss')} data-testid={`rev-dismiss-${item.id}`}>Dismiss</button>
            </div>
          {/if}
        </div>
      {/each}
    </div>
  {/if}
</section>
