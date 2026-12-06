<script lang="ts">
  // SPDX-License-Identifier: AGPL-3.0-or-later
  // REQ: DSC-001, API-901 (T50.2; ADR-1131 point 16, ADR-1134) — admin-only encrypted UniFi
  // configuration backup card and secret-omitted diff viewer (read-only, never restored).
  import { api, ApiError, type S } from '../api';
  import { dateTime } from '../format';
  import HelpButton from './HelpButton.svelte';

  let { router }: { router: string } = $props();

  let open = $state(false);
  let busy = $state(false);
  let list = $state<S['DeviceBackupListResponse'] | null>(null);
  let deviceKey = $state('controller');
  let fromVer = $state<number>(0);
  let toVer = $state<number>(0);
  let diff = $state<S['DeviceBackupDiffResponse'] | null>(null);
  let note = $state('');
  let err = $state('');

  const devices = $derived(list?.devices ?? []);
  const versions = $derived(list?.versions ?? []);
  const deviceVersions = $derived(
    versions.filter((v) => v.deviceKey === deviceKey),
  );
  const diffLines = $derived(diff?.lines ?? []);

  function syncSelections() {
    if (!list) return;
    const keys = (list.devices ?? []).map((d) => d.deviceKey);
    if (keys.length && !keys.includes(deviceKey)) {
      deviceKey = keys[0];
    }
    const vs = (list.versions ?? []).filter((v) => v.deviceKey === deviceKey);
    if (vs.length >= 2) {
      toVer = vs[0].version;
      fromVer = vs[1].version;
    } else if (vs.length === 1) {
      toVer = vs[0].version;
      fromVer = vs[0].version;
    } else {
      toVer = 0;
      fromVer = 0;
    }
  }

  async function loadList() {
    busy = true;
    err = '';
    try {
      list = await api.routerConfigBackups(router);
      syncSelections();
    } catch (e) {
      err = e instanceof ApiError ? e.message : 'Could not load configuration backups.';
    } finally {
      busy = false;
    }
  }

  async function toggleOpen() {
    open = !open;
    if (open && !list) {
      await loadList();
    }
  }

  async function snapshotNow() {
    busy = true;
    err = '';
    note = '';
    try {
      const r = await api.snapshotRouterConfigBackup(router);
      note =
        r.storedCount > 0
          ? `Stored ${r.storedCount} updated snapshot${r.storedCount === 1 ? '' : 's'} (${r.unchangedCount} unchanged).`
          : `No configuration changes (${r.unchangedCount} unchanged; no new version stored).`;
      open = true;
      await loadList();
    } catch (e) {
      err = e instanceof ApiError ? e.message : 'Snapshot failed.';
    } finally {
      busy = false;
    }
  }

  async function compare() {
    if (!fromVer || !toVer) return;
    busy = true;
    err = '';
    try {
      diff = await api.routerConfigBackupDiff(router, deviceKey, fromVer, toVer);
    } catch (e) {
      err = e instanceof ApiError ? e.message : 'Could not compute diff.';
    } finally {
      busy = false;
    }
  }

  function onDeviceChange() {
    diff = null;
    syncSelections();
  }
</script>

<div class="backups" data-testid="router-backups-card">
  <div class="head">
    <strong>Configuration backups <HelpButton id="unifi-config-backups" /></strong>
    <span class="muted small">Encrypted · diff only · never restored</span>
    <div class="btns">
      <button type="button" class="btn" data-testid="router-backup-now" disabled={busy} onclick={snapshotNow}>Back up now</button>
      <button type="button" class="btn" data-testid="router-backups-toggle" disabled={busy} onclick={toggleOpen}>{open ? 'Hide backups' : 'Show backups'}</button>
    </div>
  </div>
  {#if note}<p class="small ok-text" role="status" data-testid="router-backup-note">{note}</p>{/if}
  {#if err}<p class="small bad-text" role="alert">{err}</p>{/if}

  {#if open && list}
    {#if list.secretsLocked}
      <p class="notice warn small">The node's secrets store is locked; encrypted backups cannot be read or written until it is unlocked.</p>
    {/if}
    {#if versions.length === 0}
      <p class="small muted" data-testid="router-backups-empty">No snapshots stored yet (keeps up to {list.maxVersions} versions per device).</p>
    {:else}
      <div class="controls small">
        {#if devices.length > 1}
          <label>
            <span>Device</span>
            <select bind:value={deviceKey} onchange={onDeviceChange} aria-label="Backup device">
              {#each devices as d (d.deviceKey)}
                <option value={d.deviceKey}>{d.deviceLabel} ({d.versionCount})</option>
              {/each}
            </select>
          </label>
        {/if}
        <label>
          <span>From</span>
          <select bind:value={fromVer} data-testid="router-backup-from" aria-label="From version">
            {#each deviceVersions as v (v.version)}
              <option value={v.version}>v{v.version} ({dateTime(v.takenAt)})</option>
            {/each}
          </select>
        </label>
        <label>
          <span>To</span>
          <select bind:value={toVer} data-testid="router-backup-to" aria-label="To version">
            {#each deviceVersions as v (v.version)}
              <option value={v.version}>v{v.version} ({dateTime(v.takenAt)})</option>
            {/each}
          </select>
        </label>
        <button type="button" class="btn primary" data-testid="router-backup-compare" disabled={busy || !fromVer || !toVer} onclick={compare}>Compare</button>
      </div>
      <p class="small muted">
        {deviceVersions.length} / {list.maxVersions} versions kept for <span class="mono">{deviceKey}</span>. Secret fields are omitted from diffs.
      </p>
    {/if}

    {#if diff}
      <div class="diff-wrap" data-testid="router-backup-diff">
        <div class="diff-meta small">
          <span>v{diff.fromVersion} → v{diff.toVersion}: <strong>+{diff.addedLines}</strong> / <strong>-{diff.removedLines}</strong></span>
          {#if diff.secretsChanged}
            <span class="badge warn" data-testid="router-backup-secrets-changed">Secret fields changed (values omitted)</span>
          {/if}
          {#if diff.truncated}<span class="badge">Truncated</span>{/if}
        </div>
        {#if diffLines.length === 0}
          <p class="small muted">No non-secret configuration differences between v{diff.fromVersion} and v{diff.toVersion}.</p>
        {:else}
          <pre class="mono diff-pre">{#each diffLines as line, idx (idx)}<span class={line.kind === 'add' ? 'ln add' : line.kind === 'remove' ? 'ln rem' : line.kind === 'hunk' ? 'ln hunk' : 'ln'}>{line.kind === 'add' ? '+ ' : line.kind === 'remove' ? '- ' : line.kind === 'hunk' ? '@@ ' : '  '}{line.text}</span>
{/each}</pre>
        {/if}
      </div>
    {/if}
  {/if}
</div>

<style>
  .backups {
    margin-top: 0.75rem;
    padding-top: 0.6rem;
    border-top: 1px solid var(--border);
  }
  .head, .btns, .controls, .diff-meta {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    flex-wrap: wrap;
  }
  .btns {
    margin-left: auto;
  }
  .controls {
    margin: 0.5rem 0 0.25rem;
  }
  .controls label {
    display: flex;
    align-items: center;
    gap: 0.3rem;
  }
  .diff-pre {
    margin: 0.4rem 0 0;
    padding: 0.5rem;
    background: var(--surface-2);
    border-radius: var(--radius-sm);
    overflow-x: auto;
    max-height: 280px;
    font-size: var(--type-mono-size);
  }
  .ln {
    display: block;
  }
  .ln.add {
    color: var(--ok);
  }
  .ln.rem {
    color: var(--bad);
  }
  .ln.hunk {
    color: var(--muted);
  }
  .ok-text {
    color: var(--ok);
  }
  .bad-text {
    color: var(--bad);
  }
</style>
