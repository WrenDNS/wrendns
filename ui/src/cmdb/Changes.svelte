<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: DSC-905 (T31.15; ADR-1004 §§7-10) - the Changes (MACD) inbox: lists detected and planned
  // moves, adds, changes, and deletes with learning/overflow banners, filters, bulk approval of
  // detected adds (with dry-run count preview), planned-change creation, event timelines, and
  // human-only Approve / Reject / Mark done actions.
  import {
    ApiError,
    getJson,
    newIdemKey,
    postJson,
    when,
    type AgentPlan,
    type MacdListResponse,
    type MacdRecord,
    type PlanListResponse,
    type PlanPreview,
    type Status,
  } from './api';
  import HelpButton from './HelpButton.svelte';

  let { status, onchange }: { status: Status; onchange: () => void } = $props();
  const canWrite = $derived(status.you.role === 'operator' || status.you.role === 'admin');
  const isAdmin = $derived(status.you.role === 'admin');

  let planStateFilter = $state('pending');
  let plansData = $state<PlanListResponse | null>(null);
  let plansErr = $state('');
  let plansMsg = $state('');
  let plansMsgBad = $state(false);
  let planBusyId = $state('');

  let stateFilter = $state('open');
  let kindFilter = $state('all');
  let observedFilter = $state('all');
  let search = $state('');
  let data = $state<MacdListResponse | null>(null);
  let loading = $state(false);
  let err = $state('');
  let msg = $state('');
  let msgBad = $state(false);
  let busyKey = $state('');

  let commentDraft = $state<Record<number, string>>({});

  // Bulk approve detected adds preview
  let bulkPreview = $state<{ count: number; ids: number[] } | null>(null);

  // Request planned change form
  let reqKind = $state<'move' | 'add' | 'change' | 'delete'>('change');
  let reqUid = $state('');
  let reqAttr = $state('');
  let reqFrom = $state('');
  let reqTo = $state('');
  let reqReason = $state('');

  function buildUrl(): string {
    const p = new URLSearchParams();
    p.set('state', stateFilter);
    if (kindFilter && kindFilter !== 'all') p.set('kind', kindFilter);
    if (observedFilter && observedFilter !== 'all') p.set('observed', observedFilter);
    if (search.trim()) p.set('q', search.trim());
    return `/api/v1/macd?${p.toString()}`;
  }

  async function load() {
    loading = true;
    err = '';
    try {
      data = await getJson<MacdListResponse>(buildUrl());
    } catch (e) {
      err = e instanceof ApiError ? e.message : String(e);
    } finally {
      loading = false;
    }
  }

  const ciLabel = (name?: string | null, uid?: string | null) =>
    name && name !== uid ? `${name} (${uid})` : (uid ?? '');
  const recordLabel = (r: { source_system?: string; source_instance?: string; source_record_id?: string }) =>
    `${r.source_system}:${r.source_instance}/${r.source_record_id}`;
  const linkedTo = (uid?: string | null, name?: string | null, state?: string | null) =>
    uid ? `now on ${ciLabel(name, uid)}${state && state !== 'active' ? `, ${state}` : ''}` : 'not linked now';

  // What the plan changes, in words: each CI and each record it touches, and the values it replaces.
  function planLines(p: AgentPlan): [string, string][] {
    const v: PlanPreview = p.preview;
    const out: [string, string][] = [];
    if (v.secondary_uid) {
      out.push(['Merged away', ciLabel(v.secondary_name, v.secondary_uid)]);
      out.push(['Kept', ciLabel(v.target_name, v.target_uid)]);
    } else if (v.target_uid) {
      out.push(['CI', ciLabel(v.target_name, v.target_uid)]);
    } else if (v.uid) {
      out.push(['CI', ciLabel(v.ci_name, v.uid)]);
    }
    if (v.attribute) {
      const cur = v.current;
      out.push(['Attribute', v.attribute]);
      out.push(['Value now', cur?.value ?? 'none']);
      if (v.clear_manual) out.push(['Manual value', `${cur?.manual_value ?? 'none'} → cleared`]);
      else if (v.manual_value != null) out.push(['Manual value', `${cur?.manual_value ?? 'none'} → ${v.manual_value}`]);
      if (v.clear_pin) out.push(['Pinned source', `${cur?.pin_source ?? 'none'} → cleared`]);
      else if (v.pin_source != null) out.push(['Pinned source', `${cur?.pin_source ?? 'none'} → ${v.pin_source}`]);
    }
    if (v.source_record_id) {
      const now = p.action === 'link' ? `, ${linkedTo(v.previous_uid, v.previous_name, v.previous_state)}` : '';
      out.push(['Record', `${recordLabel(v)}${now}`]);
    }
    for (const r of v.records ?? []) {
      out.push(['Record', `${recordLabel(r)}, ${linkedTo(r.current_uid, r.current_name, r.current_state)}`]);
    }
    return out;
  }

  async function loadPlans() {
    plansErr = '';
    try {
      plansData = await getJson<PlanListResponse>(`/api/v1/plans?state=${encodeURIComponent(planStateFilter)}`);
    } catch (e) {
      plansErr = e instanceof ApiError ? e.message : String(e);
    }
  }

  async function applyPlan(p: AgentPlan) {
    planBusyId = p.id;
    plansMsg = '';
    plansMsgBad = false;
    try {
      await postJson(`/api/v1/plans/${encodeURIComponent(p.id)}/apply`, {});
      plansMsg = `Applied plan ${p.id}.`;
      await Promise.all([loadPlans(), load()]);
      onchange();
    } catch (e) {
      plansMsgBad = true;
      plansMsg = e instanceof ApiError ? e.message : String(e);
    } finally {
      planBusyId = '';
    }
  }

  async function discardPlan(p: AgentPlan) {
    planBusyId = p.id;
    plansMsg = '';
    plansMsgBad = false;
    try {
      await postJson(`/api/v1/plans/${encodeURIComponent(p.id)}/discard`, {});
      plansMsg = `Discarded plan ${p.id}.`;
      await loadPlans();
      onchange();
    } catch (e) {
      plansMsgBad = true;
      plansMsg = e instanceof ApiError ? e.message : String(e);
    } finally {
      planBusyId = '';
    }
  }

  $effect(() => {
    void status.macd_open;
    void status.plans_pending;
    load();
    loadPlans();
  });

  function canActOn(m: MacdRecord): boolean {
    if (!canWrite) return false;
    if (!m.observed && m.ci_protected && !isAdmin) return false;
    return true;
  }

  function secondApproverBlocked(m: MacdRecord): boolean {
    return (
      status.macd_settings.require_second_approver &&
      !m.observed &&
      m.requested_by !== '' &&
      m.requested_by === status.you.name
    );
  }

  async function runAction(m: MacdRecord, action: 'approve' | 'reject' | 'close') {
    busyKey = `${m.id}:${action}`;
    msg = '';
    msgBad = false;
    const comment = (commentDraft[m.id] ?? '').trim();
    try {
      await postJson(
        `/api/v1/macd/${m.id}/${action}`,
        comment ? { comment } : {},
        newIdemKey(),
      );
      const label = action === 'close' ? 'Marked done' : action === 'approve' ? 'Approved' : 'Rejected';
      msg = `${label} MACD #${m.id}.`;
      await load();
      onchange();
    } catch (e) {
      msgBad = true;
      msg = e instanceof ApiError ? e.message : String(e);
    } finally {
      busyKey = '';
    }
  }

  async function previewBulkApprove() {
    busyKey = 'bulk:preview';
    msg = '';
    msgBad = false;
    try {
      const res = await postJson<{ count: number; ids: number[] }>('/api/v1/macd/bulk-approve', {
        dry_run: true,
      });
      bulkPreview = { count: res.count, ids: res.ids };
    } catch (e) {
      msgBad = true;
      msg = e instanceof ApiError ? e.message : String(e);
    } finally {
      busyKey = '';
    }
  }

  async function applyBulkApprove() {
    if (!bulkPreview) return;
    busyKey = 'bulk:apply';
    msg = '';
    msgBad = false;
    try {
      const res = await postJson<{ approved: number }>(
        '/api/v1/macd/bulk-approve',
        { ids: bulkPreview.ids, dry_run: false, comment: 'bulk approved detected adds' },
        newIdemKey(),
      );
      bulkPreview = null;
      msg = `Approved ${res.approved} detected add change(s).`;
      await load();
      onchange();
    } catch (e) {
      msgBad = true;
      msg = e instanceof ApiError ? e.message : String(e);
    } finally {
      busyKey = '';
    }
  }

  async function submitPlanned(e: SubmitEvent) {
    e.preventDefault();
    if (!reqUid.trim()) return;
    busyKey = 'create';
    msg = '';
    msgBad = false;
    try {
      const res = await postJson<{ id: number }>(
        '/api/v1/macd',
        {
          kind: reqKind,
          uid: reqUid.trim(),
          attribute: reqAttr.trim() || null,
          from_value: reqFrom.trim() || null,
          to_value: reqTo.trim() || null,
          reason: reqReason.trim() || null,
        },
        newIdemKey(),
      );
      reqUid = '';
      reqAttr = '';
      reqFrom = '';
      reqTo = '';
      reqReason = '';
      msg = `Requested planned change #${res.id}.`;
      await load();
      onchange();
    } catch (e) {
      msgBad = true;
      msg = e instanceof ApiError ? e.message : String(e);
    } finally {
      busyKey = '';
    }
  }

  function stateBadgeClass(m: MacdRecord): string {
    if (m.display_state === 'Withdrawn') return 'badge';
    if (m.state === 'done') return 'badge ok';
    if (m.state === 'approved') return 'badge accent';
    if (m.state === 'rejected') return 'badge bad';
    return 'badge warn';
  }
</script>

<section class="page" data-testid="cmdb-changes-page">
  <div class="title-row">
    <h1>Changes (MACD)</h1>
    <HelpButton id="cmdb-companion-changes" />
  </div>

  {#if err}<p class="notice bad" role="alert">{err}</p>{/if}
  {#if msg}<p class={msgBad ? 'notice bad' : 'notice ok'} role={msgBad ? 'alert' : 'status'} data-testid="cmdb-macd-msg">{msg}</p>{/if}

  {#if data?.in_learning || status.macd_in_learning}
    <p class="notice warn" role="status" data-testid="cmdb-macd-learning">
      Learning period active: detected changes are suppressed until {when(data?.learning_until_ms ?? status.macd_learning_until_ms)} so the initial baseline settles cleanly.
    </p>
  {/if}
  {#if (data?.counts.detected_overflow ?? status.macd_detected_overflow) > 0}
    <p class="notice bad" role="status" data-testid="cmdb-macd-overflow">
      Detected change queue reached its cap ({data?.counts.detected_cap ?? 200}); {data?.counts.detected_overflow ?? status.macd_detected_overflow} additional detected change(s) were counted as overflow.
    </p>
  {/if}

  <div class="card" data-testid="cmdb-plans-card">
    <div class="title-row">
      <h2>Pending agent plans</h2>
      <HelpButton id="cmdb-companion-plans" />
    </div>
    <div class="filters">
      <div class="field">
        <label for="plans-state">State</label>
        <select id="plans-state" bind:value={planStateFilter} onchange={loadPlans} data-testid="cmdb-plans-state">
          <option value="pending">Pending</option>
          <option value="applied">Applied</option>
          <option value="discarded">Discarded</option>
          <option value="expired">Expired</option>
          <option value="all">All</option>
        </select>
      </div>
    </div>
    {#if plansErr}<p class="notice bad" role="alert">{plansErr}</p>{/if}
    {#if plansMsg}<p class={plansMsgBad ? 'notice bad' : 'notice ok'} role={plansMsgBad ? 'alert' : 'status'} data-testid="cmdb-plans-msg">{plansMsg}</p>{/if}
    {#if !plansData?.items.length}
      <p class="muted" data-testid="cmdb-plans-empty">No {planStateFilter === 'all' ? '' : `${planStateFilter} `}agent plans.</p>
    {:else}
      <div class="timeline" data-testid="cmdb-plans-list">
        {#each plansData.items as p (p.id)}
          <div class="card" style="margin-bottom: var(--space-2);" data-testid="cmdb-plan-row" data-plan-id={p.id}>
            <div class="timeline-row">
              <strong>{p.summary}</strong>
              <span class="badge">{p.tool}</span>
              <span class={p.state === 'applied' ? 'badge ok' : p.state === 'pending' ? 'badge warn' : 'badge'}>{p.state}</span>
            </div>
            <p class="small muted">
              Reason: {p.reason} · Proposed by {p.requested_by} · Expires {when(p.expires_at)} · ID <code>{p.id}</code>
            </p>
            {#if p.decided_by}
              <p class="small muted">Decided by {p.decided_by} at {when(p.decided_at ?? null)}</p>
            {/if}
            <dl class="kv small" data-testid="cmdb-plan-preview">
              {#each planLines(p) as [label, value], i (i)}
                <dt>{label}</dt>
                <dd>{value}</dd>
              {/each}
            </dl>
            <details>
              <summary class="small muted">Preview as JSON</summary>
              <pre class="raw-json">{JSON.stringify(p.preview, null, 2)}</pre>
            </details>
            {#if p.state === 'pending'}
              <div class="actions" style="margin-top: var(--space-2); margin-bottom: 0;">
                <button
                  type="button"
                  class="primary"
                  disabled={!canWrite || planBusyId !== ''}
                  onclick={() => applyPlan(p)}
                  data-testid="cmdb-plan-apply"
                >Apply</button>
                <button
                  type="button"
                  class="danger"
                  disabled={!canWrite || planBusyId !== ''}
                  onclick={() => discardPlan(p)}
                  data-testid="cmdb-plan-discard"
                >Discard</button>
              </div>
            {/if}
          </div>
        {/each}
      </div>
    {/if}
  </div>

  <div class="card">
    <form
      onsubmit={(e) => {
        e.preventDefault();
        load();
      }}
    >
      <div class="filters">
        <div class="field">
          <label for="macd-state">State</label>
          <select id="macd-state" bind:value={stateFilter} onchange={load} data-testid="cmdb-macd-state">
            <option value="open">Open</option>
            <option value="requested">Requested</option>
            <option value="approved">Approved</option>
            <option value="done">Done</option>
            <option value="rejected">Rejected / Withdrawn</option>
            <option value="all">All</option>
          </select>
        </div>
        <div class="field">
          <label for="macd-kind">Kind</label>
          <select id="macd-kind" bind:value={kindFilter} onchange={load} data-testid="cmdb-macd-kind">
            <option value="all">All</option>
            <option value="move">Move</option>
            <option value="add">Add</option>
            <option value="change">Change</option>
            <option value="delete">Delete</option>
          </select>
        </div>
        <div class="field">
          <label for="macd-obs">Origin</label>
          <select id="macd-obs" bind:value={observedFilter} onchange={load} data-testid="cmdb-macd-observed">
            <option value="all">All</option>
            <option value="detected">Detected</option>
            <option value="planned">Planned</option>
          </select>
        </div>
        <div class="field">
          <label for="macd-q">Search</label>
          <input id="macd-q" type="search" bind:value={search} placeholder="CI, attribute, value, origin" data-testid="cmdb-macd-search" />
        </div>
      </div>
      <div class="actions">
        <button type="submit" class="primary" disabled={loading}>Filter</button>
        {#if canWrite && (data?.counts.detected_adds_open ?? 0) > 0}
          <button
            type="button"
            disabled={busyKey !== ''}
            onclick={previewBulkApprove}
            data-testid="cmdb-macd-bulk-preview"
          >Bulk approve detected adds ({data?.counts.detected_adds_open})</button>
        {/if}
        {#if data}
          <span class="small muted" data-testid="cmdb-macd-counts">
            {data.counts.open} open ({data.counts.requested} requested, {data.counts.approved} approved)
          </span>
        {/if}
      </div>
    </form>

    {#if bulkPreview}
      <div class="preview-box" style="margin-top: var(--space-2);" data-testid="cmdb-macd-bulk-box">
        <p class="small">
          Ready to approve <strong>{bulkPreview.count}</strong> open detected <code>add</code> change(s).
        </p>
        <div class="actions" style="margin-bottom: 0;">
          <button type="button" class="primary" disabled={busyKey !== '' || bulkPreview.count === 0} onclick={applyBulkApprove} data-testid="cmdb-macd-bulk-apply">
            Approve {bulkPreview.count}
          </button>
          <button type="button" onclick={() => (bulkPreview = null)}>Cancel</button>
        </div>
      </div>
    {/if}
  </div>

  {#if canWrite}
    <details class="card">
      <summary>Request planned change</summary>
      <form onsubmit={submitPlanned} style="margin-top: var(--space-2);" data-testid="cmdb-macd-request-form">
        <div class="filters">
          <div class="field">
            <label for="macd-req-kind">Kind</label>
            <select id="macd-req-kind" bind:value={reqKind} data-testid="cmdb-macd-req-kind">
              <option value="change">Change</option>
              <option value="move">Move</option>
              <option value="add">Add</option>
              <option value="delete">Delete</option>
            </select>
          </div>
          <div class="field">
            <label for="macd-req-uid">CI UID or alias</label>
            <input id="macd-req-uid" type="text" required bind:value={reqUid} placeholder="ci_..." data-testid="cmdb-macd-req-uid" />
          </div>
          <div class="field">
            <label for="macd-req-attr">Attribute (optional)</label>
            <input id="macd-req-attr" type="text" bind:value={reqAttr} placeholder="e.g. port, location" data-testid="cmdb-macd-req-attr" />
          </div>
          <div class="field">
            <label for="macd-req-from">From value (optional)</label>
            <input id="macd-req-from" type="text" bind:value={reqFrom} />
          </div>
          <div class="field">
            <label for="macd-req-to">To value (optional)</label>
            <input id="macd-req-to" type="text" bind:value={reqTo} data-testid="cmdb-macd-req-to" />
          </div>
          <div class="field">
            <label for="macd-req-reason">Reason</label>
            <input id="macd-req-reason" type="text" bind:value={reqReason} placeholder="Why this change is planned" data-testid="cmdb-macd-req-reason" />
          </div>
        </div>
        <div class="actions">
          <button type="submit" class="primary" disabled={busyKey !== '' || !reqUid.trim()} data-testid="cmdb-macd-req-submit">Submit request</button>
        </div>
      </form>
    </details>
  {/if}

  {#if loading && !data}
    <p class="muted" role="status">Loading changes…</p>
  {:else if data && !data.items.length}
    <div class="card">
      <p class="muted" data-testid="cmdb-macd-empty">No MACD records match these filters.</p>
    </div>
  {:else if data}
    <div class="ci-list" data-testid="cmdb-macd-list">
      {#each data.items as m (m.id)}
        <div class="list-card" data-testid="cmdb-macd-item" data-macd-id={m.id}>
          <div class="list-head">
            <div>
              <strong>#{m.id}</strong>
              <span class="badge">{m.kind}</span>
              <span class="badge">{m.observed ? 'detected' : 'planned'}</span>
              <a href={`#/ci/${encodeURIComponent(m.uid)}`}><strong>{m.ci_name}</strong></a>
              {#if m.attribute}<span class="muted"> · <code>{m.attribute}</code></span>{/if}
            </div>
            <div class="badges">
              <span class={stateBadgeClass(m)} data-testid="cmdb-macd-item-state">{m.display_state}</span>
              {#if m.ci_protected}<span class="badge bad">Protected</span>{/if}
              {#if m.closure_reason && m.display_state !== 'Withdrawn'}<span class="badge">{m.closure_reason}</span>{/if}
            </div>
          </div>

          <dl class="kv" style="margin-top: var(--space-2); margin-bottom: var(--space-2);">
            <dt>Change</dt>
            <dd>
              <span>{m.from_value ?? '—'}</span> → <strong>{m.to_value ?? '—'}</strong>
            </dd>
            <dt>Origin</dt><dd><code>{m.origin}</code>{#if m.source_key && m.source_key !== m.origin} <span class="muted small">({m.source_key})</span>{/if}</dd>
            {#if m.reason}<dt>Reason</dt><dd>{m.reason}</dd>{/if}
            <dt>Created</dt><dd>{when(m.created_at)} by {m.requested_by}</dd>
            {#if m.approver}<dt>Decided by</dt><dd>{m.approver}{#if m.comment} — {m.comment}{/if}</dd>{/if}
          </dl>

          {#if m.events && m.events.length > 0}
            <details style="margin-bottom: var(--space-2);">
              <summary class="small muted">Events ({m.events.length})</summary>
              <div class="timeline" style="margin-top: var(--space-1);">
                {#each m.events as ev (ev.id)}
                  <div class="timeline-row small">
                    <span class="badge">{ev.from_state ? `${ev.from_state} → ${ev.to_state}` : ev.to_state}</span>
                    {#if ev.closure_reason}<span class="badge">{ev.closure_reason}</span>{/if}
                    <span>{ev.actor}</span>
                    {#if ev.comment}<span class="muted">{ev.comment}</span>{/if}
                    <span class="muted">{when(ev.at_ms)}</span>
                  </div>
                {/each}
              </div>
            </details>
          {/if}

          {#if (m.state === 'requested' || m.state === 'approved') && canActOn(m)}
            <div class="inline-form">
              <div class="field" style="flex: 1; min-width: 12rem;">
                <label for={`macd-comment-${m.id}`}>Comment (optional)</label>
                <input
                  id={`macd-comment-${m.id}`}
                  type="text"
                  placeholder="Note recorded on the transition"
                  value={commentDraft[m.id] ?? ''}
                  oninput={(e) => (commentDraft = { ...commentDraft, [m.id]: (e.currentTarget as HTMLInputElement).value })}
                  data-testid="cmdb-macd-comment"
                />
              </div>
              {#if m.state === 'requested'}
                <button
                  type="button"
                  class="primary"
                  disabled={busyKey !== '' || secondApproverBlocked(m)}
                  title={secondApproverBlocked(m) ? 'require_second_approver forbids approving your own request' : undefined}
                  onclick={() => runAction(m, 'approve')}
                  data-testid="cmdb-macd-approve"
                >Approve</button>
              {/if}
              {#if !m.observed && m.state === 'approved'}
                <button
                  type="button"
                  class="primary"
                  disabled={busyKey !== ''}
                  onclick={() => runAction(m, 'close')}
                  data-testid="cmdb-macd-close"
                >Mark done</button>
              {/if}
              <button
                type="button"
                class="danger"
                disabled={busyKey !== ''}
                onclick={() => runAction(m, 'reject')}
                data-testid="cmdb-macd-reject"
              >Reject</button>
            </div>
          {:else if (m.state === 'requested' || m.state === 'approved') && canWrite && !m.observed && m.ci_protected && !isAdmin}
            <p class="small muted">Planned changes on protected CIs require the admin role.</p>
          {/if}
        </div>
      {/each}
    </div>
  {/if}
</section>
