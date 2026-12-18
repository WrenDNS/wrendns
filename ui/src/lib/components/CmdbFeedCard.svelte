<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: DSC-918 (T31.9b, ADR-1118 point 4) — Settings → CMDB companion: the observation feed's two
  // settings (`[cmdb_feed] enabled` and `ring_mib`, an admin's) and what the feed is doing now
  // (`GET /api/v1/observations/status`: the producer, the ring's fill, the last pull and the privacy
  // level), and the CMDB export the companion imports (`GET /api/v1/cmdb/export`, T31.9c). Pairing a
  // companion moved to the Companions card (T31.24, the registry entry `cmdb`).
  import { api, type S } from '../api';
  import { can } from '../session.svelte';
  import { ago, bytes } from '../format';
  import ConfigEditor, { type Field } from './ConfigEditor.svelte';
  import HelpButton from './HelpButton.svelte';

  let status = $state<S['ObservationStatus'] | null>(null);
  let failed = $state('');

  function load() {
    api
      .observationsStatus()
      .then((s) => {
        status = s;
        failed = '';
      })
      .catch((e: unknown) => {
        status = null;
        failed = e instanceof Error ? e.message : String(e);
      });
  }
  $effect(() => {
    if (can('operator')) load();
  });

  const fields: Field[] = [
    { key: 'enabled', label: 'Send observations to a CMDB companion', type: 'bool', initial: false, helpTopic: 'cmdb-companion',
      help: 'Off: nothing is produced and nothing is kept. On: the node the network inventory is designated to keeps what its sources read in memory for the companion to pull. Not possible at query-log privacy level 2 or 3. At level 1 names are hashed, the names you gave your routers, SNMP agents and imports too. Changing the level makes the companion read everything again (record ids differ between levels).' },
    { key: 'ring_mib', label: 'Memory for unread observations (MiB)', type: 'number', placeholder: '2', min: 1, max: 16, helpTopic: 'cmdb-companion',
      help: '1 to 16. When it is full the oldest go and the companion takes a snapshot. The snapshot keeps the same amount again (at least 4 MiB). Nothing is written to disk.' },
  ];

  const summary = (d: Record<string, unknown>) =>
    `${d.enabled === true ? 'on' : 'off'}; ${String(d.ring_mib ?? 2)} MiB of memory for unread observations`;

  let exporting = $state(false);
  let exportFailed = $state('');

  /**
   * REQ: DSC-918 (T31.9c, ADR-1118 point 10) - every page of the export, one after another, saved as
   * one file: the companion's import reads it page by page (`wrendns-cmdb import-node --file`).
   */
  async function exportCmdb() {
    exporting = true;
    exportFailed = '';
    try {
      let body = '';
      let after: string | null = null;
      for (let pages = 0; pages < 10000; pages += 1) {
        const q: string = after ? `?after=${encodeURIComponent(after)}` : '';
        const res = await fetch(`/api/v1/cmdb/export${q}`, {
          credentials: 'same-origin',
          headers: { accept: 'application/x-ndjson' },
        });
        if (!res.ok) {
          const problem = (await res.json().catch(() => null)) as { detail?: string } | null;
          throw new Error(problem?.detail ?? `the export answered ${res.status}`);
        }
        const text = await res.text();
        body += text;
        const last = text.trimEnd().split('\n').pop() ?? '{}';
        const end = JSON.parse(last) as { next?: string | null };
        if (!end.next) break;
        after = end.next;
      }
      const url = URL.createObjectURL(new Blob([body], { type: 'application/x-ndjson' }));
      const a = document.createElement('a');
      a.href = url;
      a.download = 'wrendns-cmdb-export.ndjson';
      a.click();
      URL.revokeObjectURL(url);
    } catch (e: unknown) {
      exportFailed = e instanceof Error ? e.message : String(e);
    } finally {
      exporting = false;
    }
  }

  const levelWords = (l: number) =>
    l === 0 ? 'names are sent as they are' : l === 1 ? 'names are hashed' : 'the feed cannot be on at this level';
</script>

<section class="card" data-testid="cmdb-feed-card">
  <h3>CMDB companion <HelpButton id="cmdb-companion" /></h3>
  <p class="muted small">
    A CMDB companion is a separate program that keeps one record for each device and pulls what this cluster's sources read
    (the router, SNMP, Home Assistant, the neighbour table, the configuration). It only reads from the node; DNS never waits for it.
  </p>
  {#if can('operator')}
    <p class="small" data-testid="cmdb-feed-status">
      {#if status?.running}
        Producing on <strong>{status.producer}</strong>: {status.records} records, {bytes(status.ring_bytes)} of
        {bytes(status.ring_capacity_bytes)} in memory{#if status.dropped > 0}, {status.dropped} dropped before they were read{/if}.
        <span data-testid="cmdb-feed-snapshot">Snapshot: {bytes(status.snapshot_bytes ?? 0)} of {bytes(status.snapshot_capacity_bytes ?? 0)}{#if status.untracked > 0}, {status.untracked} records not sent (no room){/if}.</span>
        {status.last_pull_unix_ms ? `Last pulled ${ago(status.last_pull_unix_ms / 1000)}.` : 'Not pulled yet.'}
        Privacy level {status.privacy_level}: {levelWords(status.privacy_level)}.
      {:else if status}
        {status.enabled ? 'On, but not producing here: the node the network inventory is designated to produces.' : 'Off.'}
        Privacy level {status.privacy_level}: {levelWords(status.privacy_level)}.
        {#if status.refused_here}
          <span data-testid="cmdb-feed-refused-here">This node refuses the observations and the snapshot itself: its own privacy level is 2 or 3, or above the producer's. Read the feed through the producer.</span>
        {/if}
      {:else if failed}
        <span class="muted">Status unavailable: {failed}</span>
      {/if}
    </p>
  {/if}
  {#if can('admin')}
    <p class="small" data-testid="cmdb-export-row">
      <button type="button" class="btn" data-testid="cmdb-export" disabled={exporting} onclick={exportCmdb}>
        {exporting ? 'Exporting the CMDB…' : 'Export the CMDB (JSON lines)'}
      </button>
      <HelpButton id="cmdb-export" />
      {#if exportFailed}<span class="muted" data-testid="cmdb-export-failed">The export failed: {exportFailed}</span>{/if}
    </p>
  {/if}
  <ConfigEditor kind="cmdb_feed" path="cmdb-feed-settings" singleton role="admin" title="Observation feed" noun="observation feed settings"
    {fields} {summary} help="cmdb-companion" onchanged={load} />
</section>
