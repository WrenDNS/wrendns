<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: DSC-918, DSC-920 (T31.12; design sections 3.5, 4.3, and 7.1) - Sources page: node pull
  // state, observed sources with Admin authority/serial toggles (wren_app locked), location
  // crosswalk editor, and manual JSONL/CSV file import.
  import {
    ApiError,
    deleteJson,
    getJson,
    postText,
    putJson,
    when,
    type SourcesResponse,
    type Status,
  } from './api';
  import HelpButton from './HelpButton.svelte';

  let { status, onchange }: { status: Status; onchange: () => void } = $props();
  const canWrite = $derived(status.you.role === 'operator' || status.you.role === 'admin');
  const isAdmin = $derived(status.you.role === 'admin');

  let data = $state<SourcesResponse | null>(null);
  let err = $state('');
  let msg = $state('');
  let msgBad = $state(false);
  let busy = $state(false);

  // Location crosswalk editor
  let locSlug = $state('');
  let locSys = $state('unifi');
  let locInst = $state('');
  let locSite = $state('');

  // File import form
  let impFormat = $state<'jsonl' | 'csv'>('jsonl');
  let impSource = $state('import');
  let impInst = $state('manual');
  let impMap = $state('record_id:id,name:name,mac:mac,serial:serial');
  let impIdentitySerials = $state(false);
  let impText = $state('');

  async function load() {
    err = '';
    try {
      data = await getJson<SourcesResponse>('/api/v1/sources');
    } catch (e) {
      err = e instanceof ApiError ? e.message : String(e);
    }
  }

  $effect(() => {
    void status.source_records;
    load();
  });

  async function saveLocation(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    msg = '';
    msgBad = false;
    try {
      await putJson('/api/v1/sources/locations', {
        location: locSlug.trim(),
        source_system: locSys.trim(),
        source_instance: locInst.trim(),
        source_site_id: locSite.trim(),
      });
      msg = `Mapped ${locSys}/${locInst} site "${locSite}" to ${locSlug}.`;
      locSlug = '';
      locInst = '';
      locSite = '';
      await load();
    } catch (e) {
      msgBad = true;
      msg = e instanceof ApiError ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  async function removeLocation(source_system: string, source_instance: string, source_site_id: string) {
    busy = true;
    msg = '';
    msgBad = false;
    try {
      await deleteJson('/api/v1/sources/locations', { source_system, source_instance, source_site_id });
      msg = `Removed location mapping for ${source_system}/${source_instance}.`;
      await load();
    } catch (e) {
      msgBad = true;
      msg = e instanceof ApiError ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  async function toggleSourceCfg(s: { source_system: string; source_instance: string; authoritative_override: boolean | null; identity_serials_override: boolean | null }, field: 'auth' | 'serial') {
    busy = true;
    msg = '';
    msgBad = false;
    try {
      const authoritative = field === 'auth' ? !(s.authoritative_override ?? false) : s.authoritative_override;
      const identity_serials = field === 'serial' ? !(s.identity_serials_override ?? false) : s.identity_serials_override;
      await putJson('/api/v1/sources/config', {
        source_system: s.source_system,
        source_instance: s.source_instance,
        authoritative,
        identity_serials,
      });
      msg = `Updated ${s.source_system} (${s.source_instance}).`;
      await load();
    } catch (e) {
      msgBad = true;
      msg = e instanceof ApiError ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  async function runImport(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    msg = '';
    msgBad = false;
    try {
      const p = new URLSearchParams({ format: impFormat, source: impSource, instance: impInst });
      if (impFormat === 'csv') p.set('map', impMap);
      if (impIdentitySerials) p.set('identity_serials', 'true');
      const r = await postText<{ accepted: number; refused: unknown[] }>(`/api/v1/import?${p.toString()}`, impText);
      msg = `Imported ${r.accepted} record(s); ${r.refused.length} refused.`;
      impText = '';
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

<section class="page" data-testid="cmdb-sources-page">
  <div class="title-row">
    <h1>Sources</h1>
    <HelpButton id="cmdb-companion-sources" />
  </div>

  {#if err}<p class="notice bad" role="alert">{err}</p>{/if}
  {#if msg}<p class={msgBad ? 'notice bad' : 'notice ok'} role={msgBad ? 'alert' : 'status'} data-testid="cmdb-sources-msg">{msg}</p>{/if}

  <div class="card">
    <h2>Node feed pull</h2>
    <dl class="kv">
      <dt>State</dt><dd>{status.settings.pull ? 'on' : 'off'}</dd>
      <dt>Cursor / epoch</dt><dd><code>{status.pull.cursor ?? '-'}</code> / <code>{status.pull.epoch ?? '-'}</code></dd>
      <dt>Last good pull</dt><dd>{when(status.pull.last_ok_ms)}</dd>
      <dt>Snapshots</dt><dd>{status.pull.snapshots}</dd>
    </dl>
  </div>

  {#if data && data.silent_findings.length > 0}
    <div class="card" data-testid="cmdb-sources-silent">
      <h2>Silent sources (&gt; 24 h)</h2>
      <p class="muted small">These polled source instances have not sent data for over 24 hours.</p>
      <div class="ci-list">
        {#each data.silent_findings as f}
          <div class="list-card">
            <div class="list-head">
              <strong>{f.source_system}{#if f.source_instance}:<code>{f.source_instance}</code>{/if}</strong>
              <span class="badge warn">source_silent · {Math.floor(f.silent_secs / 3600)}h</span>
            </div>
            <div class="list-meta"><span>Last seen {when(f.last_seen)}</span></div>
          </div>
        {/each}
      </div>
    </div>
  {/if}

  <div class="card">
    <h2>Observed sources</h2>
    {#if !data?.sources.length}
      <p class="muted">No source records ingested yet.</p>
    {:else}
      <div class="ci-list" data-testid="cmdb-sources-list">
        {#each data.sources as s}
          <div class="list-card">
            <div class="list-head">
              <strong>{s.source_system}</strong>
              <div class="badges">
                {#if s.silent}<span class="badge warn">Silent</span>{/if}
                {#if s.locked_non_auth}<span class="badge warn">always non-authoritative</span>{/if}
                <span class="badge">{s.present} present</span>
                {#if s.held > 0}<span class="badge bad">{s.held} held</span>{/if}
                {#if s.muted > 0}<span class="badge">{s.muted} muted</span>{/if}
              </div>
            </div>
            <div class="list-meta">
              <span><code>{s.source_instance}</code></span>
              <span>{s.linked} linked</span>
              <span>{s.gone} gone</span>
              <span>Last seen {when(s.last_seen)}</span>
            </div>
            {#if isAdmin && !s.locked_non_auth}
              <div class="actions" style="margin-top: var(--space-2); margin-bottom: 0;">
                <button type="button" class="small" disabled={busy} onclick={() => toggleSourceCfg(s, 'auth')}>
                  Authoritative: {s.authoritative_override === null ? 'default' : s.authoritative_override ? 'yes' : 'no'}
                </button>
                <button type="button" class="small" disabled={busy} onclick={() => toggleSourceCfg(s, 'serial')}>
                  Identity serials: {s.identity_serials_override ? 'yes' : 'no'}
                </button>
              </div>
            {/if}
          </div>
        {/each}
      </div>
    {/if}
  </div>

  <div class="card" data-testid="cmdb-location-crosswalk">
    <div class="title-row">
      <h2>Location crosswalk</h2>
      <HelpButton id="cmdb-companion-location-crosswalk" />
    </div>
    {#if data?.locations.length}
      <div class="ci-list" style="margin-bottom: var(--space-3);">
        {#each data.locations as l}
          <div class="list-card">
            <div class="list-head">
              <strong><span class="badge accent">{l.location}</span></strong>
              <div class="badges">
                <span class="badge">{l.method}</span>
                <span class="badge">confidence {l.confidence}</span>
                {#if canWrite}
                  <button type="button" class="link small" disabled={busy} onclick={() => removeLocation(l.source_system, l.source_instance, l.source_site_id)}>Remove</button>
                {/if}
              </div>
            </div>
            <div class="list-meta">
              <span>{l.source_system} <code>{l.source_instance}</code></span>
              <span>site: <code>{l.source_site_id || '(default)'}</code></span>
            </div>
          </div>
        {/each}
      </div>
    {:else}
      <p class="muted">No location mappings yet.</p>
    {/if}

    {#if canWrite}
      <form onsubmit={saveLocation} class="inline-form">
        <div class="field"><label for="loc-slug">Location slug</label><input id="loc-slug" type="text" bind:value={locSlug} placeholder="site-a" data-testid="cmdb-loc-slug" /></div>
        <div class="field"><label for="loc-sys">Source system</label><input id="loc-sys" type="text" bind:value={locSys} data-testid="cmdb-loc-sys" /></div>
        <div class="field"><label for="loc-inst">Instance</label><input id="loc-inst" type="text" bind:value={locInst} placeholder="node-a/site1" data-testid="cmdb-loc-inst" /></div>
        <div class="field"><label for="loc-site">Site ID</label><input id="loc-site" type="text" bind:value={locSite} placeholder="default" data-testid="cmdb-loc-site" /></div>
        <button type="submit" class="primary" disabled={busy || !locSlug.trim() || !locSys.trim() || !locInst.trim()} data-testid="cmdb-loc-save">Save mapping</button>
      </form>
    {/if}
  </div>

  {#if canWrite}
    <div class="card" data-testid="cmdb-import-card">
      <h2>Manual import</h2>
      <form onsubmit={runImport}>
        <div class="filters">
          <div class="field">
            <label for="imp-fmt">Format</label>
            <select id="imp-fmt" bind:value={impFormat}>
              <option value="jsonl">JSON lines</option>
              <option value="csv">CSV</option>
            </select>
          </div>
          <div class="field"><label for="imp-src">Source</label><input id="imp-src" type="text" bind:value={impSource} /></div>
          <div class="field"><label for="imp-inst">Instance</label><input id="imp-inst" type="text" bind:value={impInst} /></div>
          {#if impFormat === 'csv'}
            <div class="field"><label for="imp-map">Column map</label><input id="imp-map" type="text" bind:value={impMap} /></div>
          {/if}
        </div>
        <div class="field check" style="margin-bottom: var(--space-2);">
          <input id="imp-id-serial" type="checkbox" bind:checked={impIdentitySerials} />
          <label for="imp-id-serial">Treat serials as identity-bearing</label>
        </div>
        <div class="field">
          <label for="imp-text">Records</label>
          <textarea id="imp-text" bind:value={impText} placeholder={impFormat === 'jsonl' ? '{"schema":"wrendns.observation/1",...}' : 'id,name,mac,serial\nr1,switch-1,02:00:00:00:00:01,SN12345'} data-testid="cmdb-import-text"></textarea>
        </div>
        <div class="actions" style="margin-top: var(--space-2); margin-bottom: 0;">
          <button type="submit" class="primary" disabled={busy || !impText.trim()} data-testid="cmdb-import-submit">Import</button>
        </div>
      </form>
    </div>
  {/if}
</section>
