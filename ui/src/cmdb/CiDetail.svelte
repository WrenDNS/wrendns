<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: DSC-919, DSC-920, DSC-921 (T31.12; design section 7.1) - the CI page: header, permanent
  // aliases (with revert), registry device link, confirm name/class + write-back hint, sources side
  // by side with differing fields highlighted and on-demand raw JSON, Viewer redaction for wren_app,
  // observation timeline, and link/unlink/merge/split with dry-run preview.
  import {
    ApiError,
    DEVICE_CLASSES,
    ageLabel,
    getJson,
    newIdemKey,
    postJson,
    putJson,
    when,
    whenSec,
    type CiDetailResponse,
    type ClientPolicyResponse,
    type ResolvedAttr,
    type Status,
  } from './api';
  import { groupFromText, matchedByText } from '../lib/policy';
  import { isEmbedded, openNodeDevice } from './handoff';
  import HelpButton from './HelpButton.svelte';

  const policyStateText: Record<string, string> = {
    on: 'on',
    off: 'off',
    in_effect: 'in effect now',
    not_in_effect: 'not in effect',
    not_applied: 'not applied',
    expired: 'expired',
    shadow: 'shadow',
  };
  const policyStateClass: Record<string, string> = {
    on: 'ok',
    in_effect: 'ok',
    off: '',
    not_in_effect: '',
    not_applied: 'warn',
    expired: 'warn',
    shadow: 'info',
  };

  let {
    uid,
    status,
    onchange,
  }: { uid: string; status: Status; onchange: () => void } = $props();

  const canWrite = $derived(status.you.role === 'operator' || status.you.role === 'admin');
  const isAdmin = $derived(status.you.role === 'admin');
  let detail = $state<CiDetailResponse | null>(null);
  let policy = $state<ClientPolicyResponse | null>(null);
  let policyLoading = $state(false);
  let policyErr = $state('');
  let loading = $state(false);
  let err = $state('');
  let msg = $state('');
  let msgBad = $state(false);

  // Raw JSON per source rid
  let rawMap = $state<Record<number, string>>({});
  let rawBusy = $state<Record<number, boolean>>({});

  // Confirm / write-back form
  let confirmName = $state('');
  let confirmClass = $state('unknown');
  let confirmWriteback = $state(true);

  // Attributes, pins, manual values, override list (T31.14)
  let manualDraft = $state<Record<string, string>>({});
  let pinDraft = $state<Record<string, string>>({});
  let protDraft = $state<Record<string, boolean>>({});
  let overrideText = $state('');
  let attrReason = $state('');

  // Merge / Link / Split forms
  let mergeFrom = $state('');
  let linkSys = $state('');
  let linkInst = $state('');
  let linkRec = $state('');
  let actionReason = $state('');
  let splitSelected = $state<Record<string, boolean>>({});
  let preview = $state<Record<string, unknown> | null>(null);
  let pendingAction = $state<null | { kind: 'merge' | 'link' | 'split' | 'unlink'; payload: Record<string, unknown>; path: string }>(null);
  let busy = $state(false);

  const ATTR_KEYS = [
    'name',
    'class',
    'location',
    'fqdn',
    'manufacturer',
    'model',
    'os_name',
    'os_version',
    'firmware',
    'status',
    'macs',
    'serials',
    'addresses',
    'assigned_to',
    'used_by',
    'port',
  ];

  // The page is reused from one CI to the next: only the newest load may write.
  let loadSeq = 0;

  async function loadPolicy(targetUid: string, seq: number) {
    policyLoading = true;
    try {
      const p = await getJson<ClientPolicyResponse>(`/api/v1/cis/${encodeURIComponent(targetUid)}/policy`);
      if (seq === loadSeq) policy = p;
    } catch (e) {
      if (seq === loadSeq) policyErr = e instanceof ApiError ? e.message : String(e);
    } finally {
      if (seq === loadSeq) policyLoading = false;
    }
  }

  async function load() {
    loading = true;
    err = '';
    const seq = ++loadSeq;
    policy = null;
    policyErr = '';
    policyLoading = false;
    try {
      const d = await getJson<CiDetailResponse>(`/api/v1/cis/${encodeURIComponent(uid)}`);
      if (seq !== loadSeq) return;
      detail = d;
      confirmName = d.ci.confirmed_name ?? d.ci.observed_name ?? '';
      confirmClass = d.ci.confirmed_class ?? d.ci.class ?? 'unknown';
      const nextManual: Record<string, string> = {};
      const nextPin: Record<string, string> = {};
      const nextProt: Record<string, boolean> = {};
      for (const a of d.attributes) {
        nextManual[a.name] = a.manual_value ?? '';
        nextPin[a.name] = a.pin_source ?? '';
        nextProt[a.name] = a.attr_protected;
      }
      manualDraft = nextManual;
      pinDraft = nextPin;
      protDraft = nextProt;
      overrideText = d.override_sources.join(', ');
      rawMap = {};
      splitSelected = {};
      if (d.policy) {
        void loadPolicy(d.ci.uid, seq);
      }
    } catch (e) {
      if (seq !== loadSeq) return;
      detail = null;
      err = e instanceof ApiError ? e.message : String(e);
    } finally {
      if (seq === loadSeq) loading = false;
    }
  }

  $effect(() => {
    void uid;
    preview = null;
    pendingAction = null;
    msg = '';
    load();
  });

  function canEditAttr(a: ResolvedAttr): boolean {
    if (!detail) return false;
    return isAdmin || (canWrite && !detail.ci.protected && !a.attr_protected);
  }

  async function toggleCiProtected() {
    if (!detail || !isAdmin) return;
    busy = true;
    msg = '';
    msgBad = false;
    try {
      await putJson(
        `/api/v1/cis/${encodeURIComponent(detail.ci.uid)}/attributes/protected`,
        { protected: !detail.ci.protected, reason: attrReason.trim() || 'toggled in UI' },
        newIdemKey(),
      );
      msg = detail.ci.protected ? 'Cleared CI protection.' : 'Marked CI as protected (admin-only).';
      await load();
      onchange();
    } catch (e) {
      msgBad = true;
      msg = e instanceof ApiError ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  async function saveManualAttr(a: ResolvedAttr, clear: boolean) {
    if (!detail) return;
    busy = true;
    msg = '';
    msgBad = false;
    const body: Record<string, unknown> = {
      manual_value: clear ? null : (manualDraft[a.name] ?? '').trim(),
      reason: attrReason.trim() || (clear ? 'cleared manual value in UI' : 'set manual value in UI'),
    };
    if (isAdmin && !clear) body.protected = !!protDraft[a.name];
    try {
      await putJson(
        `/api/v1/cis/${encodeURIComponent(detail.ci.uid)}/attributes/${encodeURIComponent(a.name)}`,
        body,
        newIdemKey(),
      );
      msg = clear ? `Cleared manual value for ${a.name}.` : `Saved manual value for ${a.name}.`;
      await load();
      onchange();
    } catch (e) {
      msgBad = true;
      msg = e instanceof ApiError ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  async function savePinAttr(a: ResolvedAttr, clear: boolean) {
    if (!detail) return;
    busy = true;
    msg = '';
    msgBad = false;
    const val = clear ? null : (pinDraft[a.name] ?? '').trim() || null;
    try {
      await putJson(
        `/api/v1/cis/${encodeURIComponent(detail.ci.uid)}/attributes/${encodeURIComponent(a.name)}`,
        { pin_source: val, reason: attrReason.trim() || (val ? 'pinned source in UI' : 'unpinned source in UI') },
        newIdemKey(),
      );
      msg = val ? `Pinned ${a.name} to ${val}.` : `Unpinned ${a.name}.`;
      await load();
      onchange();
    } catch (e) {
      msgBad = true;
      msg = e instanceof ApiError ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  async function saveOverride(clear: boolean) {
    if (!detail) return;
    busy = true;
    msg = '';
    msgBad = false;
    const sources = clear
      ? []
      : overrideText
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean);
    try {
      await putJson(
        `/api/v1/cis/${encodeURIComponent(detail.ci.uid)}/override`,
        { sources, reason: attrReason.trim() || (clear ? 'cleared override in UI' : 'updated override in UI') },
        newIdemKey(),
      );
      msg = clear ? 'Cleared per-CI override order.' : 'Saved per-CI override order.';
      await load();
      onchange();
    } catch (e) {
      msgBad = true;
      msg = e instanceof ApiError ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  async function clearFlag(attr: string) {
    if (!detail) return;
    busy = true;
    msg = '';
    msgBad = false;
    try {
      await postJson(
        `/api/v1/cis/${encodeURIComponent(detail.ci.uid)}/attributes/${encodeURIComponent(attr)}/clear-flag`,
        { reason: attrReason.trim() || 'cleared unexpected-change flag in UI' },
        newIdemKey(),
      );
      msg = `Cleared unexpected-change flag on ${attr}.`;
      await load();
      onchange();
    } catch (e) {
      msgBad = true;
      msg = e instanceof ApiError ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  async function toggleRaw(rid: number) {
    if (rid in rawMap) {
      const next = { ...rawMap };
      delete next[rid];
      rawMap = next;
      return;
    }
    rawBusy = { ...rawBusy, [rid]: true };
    try {
      const r = await getJson<{ raw: unknown }>(`/api/v1/cis/${encodeURIComponent(detail?.ci.uid ?? uid)}/sources/${rid}/raw`);
      rawMap = { ...rawMap, [rid]: JSON.stringify(r.raw ?? {}, null, 2) };
    } catch (e) {
      msgBad = true;
      msg = e instanceof ApiError ? e.message : String(e);
    } finally {
      rawBusy = { ...rawBusy, [rid]: false };
    }
  }

  async function submitConfirm(e: SubmitEvent) {
    e.preventDefault();
    if (!detail) return;
    busy = true;
    msg = '';
    msgBad = false;
    try {
      const r = await postJson<{ confirmed_name: string; writeback: { attempted: boolean; ok?: boolean; error?: string; reason?: string } }>(
        `/api/v1/cis/${encodeURIComponent(detail.ci.uid)}/confirm`,
        { name: confirmName, class: confirmClass, writeback: confirmWriteback, reason: actionReason || 'confirmed in UI' },
      );
      if (r.writeback.attempted && r.writeback.ok) {
        msg = `Confirmed "${r.confirmed_name}" and wrote hint to WrenDNS.`;
      } else if (r.writeback.attempted && !r.writeback.ok) {
        msgBad = true;
        msg = `Confirmed "${r.confirmed_name}", but node write-back failed: ${r.writeback.error ?? 'unknown error'}`;
      } else {
        msg = `Confirmed "${r.confirmed_name}".`;
      }
      await load();
      onchange();
    } catch (e) {
      msgBad = true;
      msg = e instanceof ApiError ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  async function runPreview(kind: 'merge' | 'link' | 'split' | 'unlink', path: string, payload: Record<string, unknown>) {
    busy = true;
    msg = '';
    msgBad = false;
    try {
      preview = await postJson<Record<string, unknown>>(path, { ...payload, dry_run: true });
      pendingAction = { kind, path, payload };
    } catch (e) {
      preview = null;
      pendingAction = null;
      msgBad = true;
      msg = e instanceof ApiError ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  async function applyPending() {
    if (!pendingAction) return;
    busy = true;
    msg = '';
    msgBad = false;
    try {
      const res = await postJson<Record<string, unknown>>(pendingAction.path, { ...pendingAction.payload, dry_run: false }, newIdemKey());
      const kind = pendingAction.kind;
      preview = null;
      pendingAction = null;
      if (kind === 'split' && typeof res.new_uid === 'string') {
        msg = `Split completed. New CI: ${res.new_uid}`;
      } else {
        msg = `Applied ${kind}.`;
      }
      await load();
      onchange();
    } catch (e) {
      msgBad = true;
      msg = e instanceof ApiError ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  async function revertAlias(alias: string) {
    if (!detail) return;
    busy = true;
    msg = '';
    msgBad = false;
    try {
      await postJson(`/api/v1/cis/${encodeURIComponent(detail.ci.uid)}/aliases/${encodeURIComponent(alias)}/revert`, {
        reason: actionReason || 'reverted in UI',
      });
      msg = `Reverted alias ${alias}.`;
      await load();
      onchange();
    } catch (e) {
      msgBad = true;
      msg = e instanceof ApiError ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  function openDevice() {
    const id = detail?.ci.registry_device_id;
    if (!id) return;
    if (!openNodeDevice(id)) {
      if (status.settings.node_url) {
        window.open(`${status.settings.node_url.replace(/\/$/, '')}/#/clients?device=${encodeURIComponent(id)}`, '_blank', 'noopener,noreferrer');
      }
    }
  }

  function splitKey(s: { source_system: string; source_instance: string; source_record_id: string }) {
    return `${s.source_system}\u241f${s.source_instance}\u241f${s.source_record_id}`;
  }

  function selectedSplitRecords() {
    if (!detail) return [];
    return detail.sources
      .filter((s) => splitSelected[splitKey(s)])
      .map((s) => ({
        source_system: s.source_system,
        source_instance: s.source_instance,
        source_record_id: s.source_record_id,
      }));
  }
</script>

<section class="page" data-testid="cmdb-ci-detail">
  <div class="actions">
    <a href="#/cis">← All CIs</a>
  </div>

  {#if loading && !detail}
    <p class="muted" role="status">Loading configuration item…</p>
  {:else if err}
    <p class="notice bad" role="alert">{err}</p>
  {:else if detail}
    <div class="card">
      <div class="title-row">
        <h1 data-testid="cmdb-ci-name">{detail.ci.name}</h1>
        <span class="badge">{detail.ci.category} / {detail.ci.class}</span>
        {#if detail.ci.location}<span class="badge accent">{detail.ci.location}</span>{/if}
        {#if detail.ci.randomised}<span class="badge">Randomised MAC</span>{/if}
        {#if detail.ci.protected}<span class="badge warn" data-testid="cmdb-ci-protected-badge">Protected</span>{/if}
        {#if detail.ci.conflict_count > 0}<span class="badge warn">Conflict ({detail.ci.conflict_count})</span>{/if}
        {#if detail.ci.fallback_count > 0}<span class="badge">Fallback ({detail.ci.fallback_count})</span>{/if}
        {#if detail.unexpected_flags.length > 0}<span class="badge bad" data-testid="cmdb-ci-unexpected-badge">Unexpected ({detail.unexpected_flags.length})</span>{/if}
        {#if detail.ci.state !== 'active'}<span class="badge">{detail.ci.state}</span>{/if}
      </div>

      {#if detail.ci.aliased}
        <p class="notice warn" role="status">
          You opened permanent alias <code>{detail.ci.requested_uid}</code>, which points to <code>{detail.ci.uid}</code>.
        </p>
      {/if}

      <dl class="kv">
        <dt>UID</dt><dd><code data-testid="cmdb-ci-uid">{detail.ci.uid}</code></dd>
        <dt>Manufacturer / model</dt><dd>{[detail.ci.manufacturer, detail.ci.model].filter(Boolean).join(' ') || '-'}</dd>
        <dt>Confirmed name / class</dt><dd>{detail.ci.confirmed_name ?? '-'} {detail.ci.confirmed_class ? `(${detail.ci.confirmed_class})` : ''}</dd>
        <dt>Last seen</dt><dd>{when(detail.ci.last_seen)}{#if detail.ci.days_seen > 0} <span class="muted small">({detail.ci.days_seen} day(s) seen)</span>{/if}</dd>
        <dt>Registry device</dt>
        <dd>
          {#if detail.ci.registry_device_id}
            <code>{detail.ci.registry_device_id}</code>
            {#if isEmbedded() || status.settings.node_url}
              <button type="button" class="link" onclick={openDevice} data-testid="cmdb-open-node-device">Open in WrenDNS</button>
            {/if}
          {:else}
            -
          {/if}
        </dd>
        <dt>Permanent aliases</dt>
        <dd>
          {#if !detail.ci.aliases.length}
            -
          {:else}
            <div class="badges">
              {#each detail.ci.aliases as a}
                <span class="badge">
                  <code>{a.alias}</code>{#if a.reverted} (reverted){/if}
                  {#if !a.reverted && canWrite}
                    <button type="button" class="link small" onclick={() => revertAlias(a.alias)} disabled={busy}>Revert</button>
                  {/if}
                </span>
              {/each}
            </div>
          {/if}
        </dd>
      </dl>

      {#if detail.ci.idents.length}
        <p class="small muted">Identity keys:
          {#each detail.ci.idents as id, idx}
            {#if idx > 0}, {/if}<code>{id.kind}:{id.value}</code>
          {/each}
        </p>
      {/if}
    </div>

    {#if msg}
      <p class={msgBad ? 'notice bad' : 'notice ok'} role={msgBad ? 'alert' : 'status'} data-testid="cmdb-ci-msg">{msg}</p>
    {/if}

    {#if detail.quarantine.some((q) => q.state === 'open')}
      <div class="notice bad" role="status">
        Open quarantine conflict(s) on this CI. <a href="#/quarantine">Open Quarantine</a>
      </div>
    {/if}
    {#if detail.review.length}
      <div class="notice warn" role="status">
        {detail.review.length} open review item(s) reference this CI. <a href="#/review">Open Review queue</a>
      </div>
    {/if}

    <div class="card" data-testid="cmdb-ci-attributes">
      <div class="title-row">
        <h2>Merged attributes &amp; definitive sources</h2>
        <HelpButton id="cmdb-companion-ci-attributes" />
      </div>
      {#if isAdmin}
        <div class="actions">
          <button
            type="button"
            class="small"
            disabled={busy}
            onclick={toggleCiProtected}
            data-testid="cmdb-ci-protected-toggle"
          >
            {detail.ci.protected ? 'Remove CI protection' : 'Protect this CI (admin-only)'}
          </button>
          <span class="small muted">Manual: {detail.manual_count} / {detail.manual_cap}</span>
        </div>
      {/if}
      {#if canWrite && (isAdmin || !detail.ci.protected)}
        <div class="field" style="margin-bottom: var(--space-2);">
          <label for="attr-reason">Reason for attribute / pin / override edits</label>
          <input id="attr-reason" type="text" bind:value={attrReason} placeholder="Optional explanation" />
        </div>
      {/if}
      <div class="ci-list">
        {#each detail.attributes.filter((a) => a.name !== 'protected') as a (a.name)}
          <div class="list-card" data-testid={`cmdb-attr-${a.name}`}>
            <div class="list-head">
              <div>
                <strong>{a.name}</strong>:
                <span data-testid={`cmdb-attr-val-${a.name}`}>{a.value ?? '-'}</span>
              </div>
              <div class="badges">
                {#if a.deciding_source}
                  <span class="badge accent" data-testid={`cmdb-attr-source-${a.name}`}>{a.deciding_source}</span>
                {/if}
                {#if a.step_label}<span class="badge">{a.step_label}</span>{/if}
                {#if a.pin_source}<span class="badge ok">pinned: {a.pin_source}</span>{/if}
                {#if a.fallback}
                  <span class="badge warn" data-testid={`cmdb-attr-fallback-${a.name}`}>
                    Fallback (definitive {a.fallback.definitive_source}: {a.fallback.definitive_value}, {ageLabel(a.fallback.age_secs)} ago)
                  </span>
                {/if}
                {#if a.stale}<span class="badge warn" data-testid={`cmdb-attr-stale-${a.name}`}>Stale</span>{/if}
                {#if a.attr_protected}<span class="badge bad">Protected</span>{/if}
                {#if a.unexpected_flag}
                  <span class="badge bad" data-testid={`cmdb-attr-flagged-${a.name}`}>Unexpected change</span>
                  <HelpButton id="cmdb-companion-clear-flag" />
                  {#if canWrite}
                    <button
                      type="button"
                      class="small"
                      disabled={busy}
                      onclick={() => clearFlag(a.name)}
                      data-testid={`cmdb-clear-flag-${a.name}`}
                    >Clear flag</button>
                  {/if}
                {/if}
                {#if a.conflict && !a.conflict.muted}
                  <a href="#/conflicts" class="badge warn">Conflict ({a.conflict.differing.length})</a>
                {/if}
              </div>
            </div>
            {#if canEditAttr(a) && (a.allow_manual || (a.cardinality === 'single' && !a.manual_only))}
              <details style="margin-top: var(--space-1);">
                <summary class="small muted">Edit {a.name}</summary>
                {#if a.allow_manual}
                  <div class="inline-form">
                    <div class="field">
                      <label for={`manual-${a.name}`}>Manual value</label>
                      <input
                        id={`manual-${a.name}`}
                        type="text"
                        value={manualDraft[a.name] ?? ''}
                        oninput={(e) => (manualDraft = { ...manualDraft, [a.name]: (e.currentTarget as HTMLInputElement).value })}
                        data-testid={`cmdb-attr-manual-input-${a.name}`}
                      />
                    </div>
                    {#if isAdmin}
                      <label class="field check small">
                        <input
                          type="checkbox"
                          checked={protDraft[a.name] ?? false}
                          onchange={(e) => (protDraft = { ...protDraft, [a.name]: (e.currentTarget as HTMLInputElement).checked })}
                          data-testid={`cmdb-attr-protect-check-${a.name}`}
                        />
                        Protect attribute
                      </label>
                    {/if}
                    <button
                      type="button"
                      class="small primary"
                      disabled={busy || !(manualDraft[a.name] ?? '').trim()}
                      onclick={() => saveManualAttr(a, false)}
                      data-testid={`cmdb-attr-manual-save-${a.name}`}
                    >Save manual</button>
                    {#if a.manual_value !== null}
                      <button type="button" class="small" disabled={busy} onclick={() => saveManualAttr(a, true)}>Clear</button>
                    {/if}
                  </div>
                {/if}
                {#if a.cardinality === 'single' && !a.manual_only}
                  <div class="inline-form">
                    <div class="field">
                      <label for={`pin-${a.name}`}>Pin source (e.g. manual, snmp, unifi:u1)</label>
                      <input
                        id={`pin-${a.name}`}
                        type="text"
                        placeholder="source[:instance]"
                        value={pinDraft[a.name] ?? ''}
                        oninput={(e) => (pinDraft = { ...pinDraft, [a.name]: (e.currentTarget as HTMLInputElement).value })}
                        data-testid={`cmdb-attr-pin-input-${a.name}`}
                      />
                    </div>
                    <button
                      type="button"
                      class="small"
                      disabled={busy || !(pinDraft[a.name] ?? '').trim()}
                      onclick={() => savePinAttr(a, false)}
                      data-testid={`cmdb-attr-pin-save-${a.name}`}
                    >Pin</button>
                    {#if a.pin_source}
                      <button type="button" class="small" disabled={busy} onclick={() => savePinAttr(a, true)}>Unpin</button>
                    {/if}
                  </div>
                {/if}
              </details>
            {/if}
          </div>
        {/each}
      </div>
    </div>

    <div class="card" data-testid="cmdb-ci-override">
      <div class="title-row">
        <h2>Per-CI override list</h2>
        <HelpButton id="cmdb-companion-ci-override" />
      </div>
      <p class="small muted">
        Applies to all non-manual-only attributes on this CI (Step 2, after per-attribute pins).
        Pins + overrides: <strong>{detail.pin_override_count} / {detail.pin_override_cap}</strong>.
      </p>
      {#if isAdmin || (canWrite && !detail.ci.protected)}
        <div class="inline-form">
          <div class="field">
            <label for="ci-override-input">Source order (comma-separated)</label>
            <input
              id="ci-override-input"
              type="text"
              bind:value={overrideText}
              placeholder="snmp, unifi, home_assistant"
              data-testid="cmdb-override-input"
            />
          </div>
          <button type="button" class="primary" disabled={busy} onclick={() => saveOverride(false)} data-testid="cmdb-override-save">Save override</button>
          {#if detail.override_sources.length}
            <button type="button" disabled={busy} onclick={() => saveOverride(true)}>Clear</button>
          {/if}
        </div>
      {:else}
        <p class="muted small">{detail.override_sources.length ? detail.override_sources.join(' → ') : 'None configured.'}</p>
      {/if}
    </div>

    <div class="card" data-testid="cmdb-ci-macd">
      <div class="title-row">
        <h2>MACD changes ({detail.macd.length})</h2>
        <HelpButton id="cmdb-companion-ci-macd" />
      </div>
      {#if !detail.macd.length}
        <p class="muted small">No MACD records for this CI. <a href="#/changes">Open Changes</a></p>
      {:else}
        <div class="ci-list">
          {#each detail.macd as m (m.id)}
            <div class="list-card">
              <div class="list-head">
                <div>
                  <a href="#/changes"><strong>#{m.id}</strong></a>
                  <span class="badge">{m.kind}</span>
                  <span class="badge">{m.observed ? 'detected' : 'planned'}</span>
                  {#if m.attribute}<code>{m.attribute}</code>{/if}
                </div>
                <span class={m.display_state === 'Withdrawn' ? 'badge' : m.state === 'done' ? 'badge ok' : m.state === 'rejected' ? 'badge bad' : 'badge warn'}>{m.display_state}</span>
              </div>
              <div class="list-meta">
                <span>{m.from_value ?? '—'} → {m.to_value ?? '—'}</span>
                <span>{m.origin}</span>
                <span>{when(m.created_at)}</span>
              </div>
            </div>
          {/each}
        </div>
      {/if}
    </div>

    <div class="card" data-testid="cmdb-ci-history">
      <div class="title-row">
        <h2>Value history ({detail.history.length})</h2>
        <HelpButton id="cmdb-companion-ci-history" />
      </div>
      {#if !detail.history.length}
        <p class="muted small">No merged-value changes recorded yet.</p>
      {:else}
        <div class="timeline">
          {#each detail.history as h (h.id)}
            <div class="timeline-row small" data-testid="cmdb-history-row">
              <strong>{h.attribute}</strong>
              <span>{h.old_value ?? '—'} → {h.new_value ?? '—'}</span>
              <span class="badge">{h.deciding_source}</span>
              <span class="muted">{when(h.at_ms)}</span>
            </div>
          {/each}
        </div>
      {/if}
    </div>

    <div class="card" data-testid="cmdb-ci-sources">
      <div class="title-row">
        <h2>Sources side by side</h2>
        <HelpButton id="cmdb-companion-ci-sources" />
      </div>
      {#if detail.diff_fields.length}
        <p class="small muted">Highlighted fields differ between sources: {detail.diff_fields.join(', ')}</p>
      {/if}
      {#if !detail.sources.length}
        <p class="muted">No source records linked to this CI.</p>
      {:else}
        <div class="sources-grid">
          {#each detail.sources as s (s.source_system + s.source_instance + s.source_record_id)}
            <div class="source-col" class:held={s.state === 'held'} data-testid="cmdb-source-col">
              <div class="list-head">
                <strong>{s.source_system}</strong>
                <div class="badges">
                  {#if s.claimed_by_app}<span class="badge warn">claimed by the app</span>{/if}
                  {#if s.authoritative}<span class="badge ok">authoritative</span>{/if}
                  <span class="badge">{s.method}</span>
                  {#if s.state !== 'active'}<span class="badge warn">{s.state}</span>{/if}
                </div>
              </div>
              <div class="small muted">
                <div><code>{s.source_instance}</code></div>
                <div><code>{s.source_record_id}</code></div>
                <div>First {when(s.first_seen)} · Last {when(s.last_seen)}</div>
              </div>

              {#if s.redacted}
                <p class="notice warn small" data-testid="cmdb-wren-app-redacted">
                  A desktop app report exists ({when(s.last_seen)}). Its values and raw record are shown to Operator and Admin only.
                </p>
              {:else}
                {#each ATTR_KEYS as k}
                  {#if s.attrs[k] !== undefined}
                    <div class="attr-row" class:diff={detail.diff_fields.includes(k)} data-diff={detail.diff_fields.includes(k) ? k : undefined}>
                      <span class="attr-k">{k}</span>
                      <span>{String(s.attrs[k])}</span>
                    </div>
                  {/if}
                {/each}
                {#if s.parent}
                  <div class="attr-row">
                    <span class="attr-k">parent</span>
                    <span>{s.parent.relation} <code>{s.parent.source_record_id}</code></span>
                  </div>
                {/if}
              {/if}

              <div class="actions">
                {#if canWrite}
                  <label class="small"><input type="checkbox" bind:checked={splitSelected[splitKey(s)]} /> Select for split</label>
                  <button
                    type="button"
                    class="small"
                    disabled={busy}
                    onclick={() =>
                      runPreview('unlink', `/api/v1/cis/${encodeURIComponent(detail?.ci.uid ?? uid)}/unlink`, {
                        source_system: s.source_system,
                        source_instance: s.source_instance,
                        source_record_id: s.source_record_id,
                        reason: actionReason || 'unlinked in UI',
                      })}>Unlink</button>
                {/if}
                {#if s.rid !== null && s.raw_available}
                  <button type="button" class="link small" disabled={rawBusy[s.rid]} onclick={() => s.rid !== null && toggleRaw(s.rid)} data-testid="cmdb-toggle-raw">
                    {s.rid in rawMap ? 'Hide raw' : 'Show raw'}
                  </button>
                {/if}
              </div>
              {#if s.rid !== null && s.rid in rawMap}
                <pre class="raw-json" data-testid="cmdb-raw-json">{rawMap[s.rid]}</pre>
              {/if}
            </div>
          {/each}
        </div>
      {/if}
    </div>

    {#if canWrite}
      <div class="card" data-testid="cmdb-ci-actions">
        <div class="title-row">
          <h2>Confirm and curate</h2>
          <HelpButton id="cmdb-companion-ci-actions" />
        </div>
        <form onsubmit={submitConfirm}>
          <div class="inline-form">
            <div class="field">
              <label for="confirm-name">Confirmed name</label>
              <input id="confirm-name" type="text" maxlength="64" bind:value={confirmName} data-testid="cmdb-confirm-name" />
            </div>
            <div class="field">
              <label for="confirm-class">Confirmed class</label>
              <select id="confirm-class" bind:value={confirmClass} data-testid="cmdb-confirm-class">
                {#each DEVICE_CLASSES as c}<option value={c}>{c}</option>{/each}
              </select>
            </div>
            <div class="field check">
              <input id="confirm-wb" type="checkbox" bind:checked={confirmWriteback} />
              <label for="confirm-wb">Write hint to WrenDNS</label>
            </div>
            <button type="submit" class="primary" disabled={busy || !confirmName.trim()} data-testid="cmdb-confirm-btn">Confirm</button>
          </div>
        </form>

        <div class="field" style="margin-top: var(--space-3);">
          <label for="action-reason">Reason for link, unlink, merge, or split</label>
          <input id="action-reason" type="text" bind:value={actionReason} placeholder="Why this change is made" />
        </div>

        <div class="split-grid">
          <div class="inline-form">
            <div class="field">
              <label for="merge-from">Merge another CI into this one (UID)</label>
              <input id="merge-from" type="text" bind:value={mergeFrom} placeholder="ci_..." data-testid="cmdb-merge-from" />
            </div>
            <button
              type="button"
              disabled={busy || !mergeFrom.trim()}
              onclick={() =>
                runPreview('merge', '/api/v1/cis/merge', {
                  into: detail?.ci.uid,
                  from: mergeFrom.trim(),
                  reason: actionReason || 'merged in UI',
                })}
              data-testid="cmdb-merge-preview">Preview merge</button>
          </div>

          <div class="actions" style="align-items: flex-end;">
            <button
              type="button"
              disabled={busy || !selectedSplitRecords().length}
              onclick={() =>
                runPreview('split', `/api/v1/cis/${encodeURIComponent(detail?.ci.uid ?? uid)}/split`, {
                  records: selectedSplitRecords(),
                  reason: actionReason || 'split in UI',
                })}
              data-testid="cmdb-split-preview">Preview split ({selectedSplitRecords().length})</button>
          </div>
        </div>

        <div class="inline-form">
          <div class="field"><label for="link-sys">Link source system</label><input id="link-sys" type="text" bind:value={linkSys} placeholder="unifi" /></div>
          <div class="field"><label for="link-inst">Instance</label><input id="link-inst" type="text" bind:value={linkInst} placeholder="node-a/site1" /></div>
          <div class="field"><label for="link-rec">Record ID</label><input id="link-rec" type="text" bind:value={linkRec} placeholder="client-1" /></div>
          <button
            type="button"
            disabled={busy || !linkSys.trim() || !linkInst.trim() || !linkRec.trim()}
            onclick={() =>
              runPreview('link', `/api/v1/cis/${encodeURIComponent(detail?.ci.uid ?? uid)}/link`, {
                source_system: linkSys.trim(),
                source_instance: linkInst.trim(),
                source_record_id: linkRec.trim(),
                reason: actionReason || 'linked in UI',
              })}>Preview link</button>
        </div>

        {#if preview && pendingAction}
          <div class="preview-box" data-testid="cmdb-action-preview">
            <strong>Preview ({pendingAction.kind})</strong>
            <pre class="raw-json">{JSON.stringify(preview, null, 2)}</pre>
            <div class="actions" style="margin-top: var(--space-2); margin-bottom: 0;">
              <button type="button" class="primary" disabled={busy} onclick={applyPending} data-testid="cmdb-action-apply">Apply</button>
              <button
                type="button"
                onclick={() => {
                  preview = null;
                  pendingAction = null;
                }}>Cancel</button>
            </div>
          </div>
        {/if}
      </div>
    {/if}

    {#if detail.policy}
      <div class="card" data-testid="cmdb-ci-policy">
        <div class="title-row">
          <h2>Effective DNS policy</h2>
          <HelpButton id="cmdb-companion-ci-policy" />
        </div>
        {#if policyLoading}
          <p class="muted" role="status">Loading effective DNS policy from WrenDNS…</p>
        {:else if policyErr}
          <p class="notice warn" role="status" data-testid="cmdb-ci-policy-error">
            Could not load effective DNS policy: {policyErr}
          </p>
        {:else if policy}
          <p data-testid="cmdb-ci-policy-group">
            <span class="muted small">Group</span>
            <strong>{policy.group ?? 'default'}</strong>
            <span class="muted small">from {policy.groupFrom ? (groupFromText[policy.groupFrom] ?? policy.groupFrom) : 'default'}{policy.groupKey ? ` (${policy.groupKey})` : ''}</span>
          </p>
          {#if policy.identifiedBy}
            <p class="small" data-testid="cmdb-ci-policy-key">
              <span class="muted">Recognized by</span>
              <span class="badge">{matchedByText[policy.identifiedBy] ?? policy.identifiedBy}</span>
              {#if policy.matchedKey}<code>{policy.matchedKey}</code>{/if}
            </p>
          {/if}
          {#if policy.sections?.length}
            <div class="timeline" data-testid="cmdb-ci-policy-sections">
              {#each policy.sections as sec, idx (sec.id ?? sec.kind ?? idx)}
                <div class="timeline-row">
                  <strong>{sec.title ?? sec.label ?? sec.kind ?? sec.id ?? 'Section'}</strong>
                  {#if sec.state}
                    <span class={`badge ${policyStateClass[sec.state] ?? ''}`}>{policyStateText[sec.state] ?? sec.state}</span>
                  {/if}
                  {#if sec.summary}<span class="muted">{sec.summary}</span>{/if}
                </div>
                {#if sec.items?.length}
                  {#each sec.items as item, iidx (iidx)}
                    <div class="timeline-row small" style="padding-left: var(--space-3);" data-testid="cmdb-ci-policy-item">
                      <span>{item.label ?? item.name ?? item.value ?? ''}</span>
                      {#if item.state}
                        <span class={`badge ${policyStateClass[item.state] ?? ''}`}>{policyStateText[item.state] ?? item.state}</span>
                      {/if}
                      {#if item.untilUnixSeconds}<span class="muted">until {whenSec(item.untilUnixSeconds)}</span>{/if}
                      {#if item.summary ?? item.detail}<span class="muted">{item.summary ?? item.detail}</span>{/if}
                      {#if item.from}<span class="muted">· {item.from}</span>{/if}
                    </div>
                  {/each}
                {/if}
              {/each}
            </div>
          {/if}
          {#if policy.notes?.length}
            {#each policy.notes as note, nidx (nidx)}
              <p class="small muted">{note}</p>
            {/each}
          {/if}
          <p class="small muted">Source: <code>{detail.policy.node_path}</code></p>
        {/if}
      </div>
    {/if}

    <details class="card" open={detail.timeline.length <= 20}>
      <summary>Observation timeline ({detail.timeline.length})</summary>
      {#if !detail.timeline.length}
        <p class="muted">No observations recorded yet.</p>
      {:else}
        <div class="timeline" data-testid="cmdb-timeline">
          {#each detail.timeline as t}
            <div class="timeline-row">
              <span class="badge">{t.type}{t.outbound ? ' outbound' : ''}</span>
              <span>{t.source_system} <code>{t.source_record_id}</code></span>
              {#if t.type === 'window'}
                <span>{t.kind} · window {whenSec(t.window)}</span>
              {:else}
                <span>{t.gone ? 'gone' : 'present'} · {t.count} windows ({whenSec(t.first_window)} → {whenSec(t.last_window)})</span>
              {/if}
            </div>
          {/each}
        </div>
      {/if}
    </details>

    <details class="card">
      <summary>Decisions ({detail.decisions.length})</summary>
      {#if !detail.decisions.length}
        <p class="muted">No decisions recorded.</p>
      {:else}
        <div class="timeline">
          {#each detail.decisions as d}
            <div class="timeline-row">
              <span class="badge">{d.kind}</span>
              <span>{when(d.at_ms)}</span>
              <span>by {d.by_who}</span>
              {#if d.source_system}<span>{d.source_system} <code>{d.source_record_id}</code></span>{/if}
              {#if d.detail}<span><code>{d.detail}</code></span>{/if}
            </div>
          {/each}
        </div>
      {/if}
    </details>
  {/if}
</section>
