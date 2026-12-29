<script lang="ts">
  // REQ: API-007 (T24.18, ADR-940, ADR-941) — Settings → Import from Pi-hole, admins only: upload a
  // Teleporter export or a gravity.db, see what would be added, changed or skipped (and, with a Pi-hole
  // address, a sample resolved through both servers), then apply the preview as one change. Nothing
  // changes until the apply; the apply is typed and audited.
  import { api, type PiholeApplied, type PiholePreview } from '../api';
  import { dateTime } from '../format';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  // REQ: API-903 (T40.10) — with `unbound` the card takes an unbound.conf and the files it includes.
  let { unbound = false }: { unbound?: boolean } = $props();
  const id = $derived(unbound ? 'unbound' : 'pihole');

  let files = $state<File[]>([]);
  let compareOn = $state(false);
  let piholeAddr = $state('');
  let ourAddr = $state('');
  let samplesText = $state('');
  let busy = $state<'' | 'preview' | 'apply' | 'discard'>('');
  let error = $state<unknown>(null);
  let preview = $state<PiholePreview | null>(null);
  let applied = $state<PiholeApplied | null>(null);
  let confirmText = $state('');
  let showAll = $state(false);
  let fileInput = $state<HTMLInputElement | null>(null);

  // The preview lists the first fifty items unless asked for all of them.
  const shown = $derived(preview ? (showAll ? preview.items : preview.items.slice(0, 50)) : []);
  const differ = (p: PiholePreview) => (p.compare ? p.compare.names - p.compare.agree : 0);

  function pick(e: Event) {
    files = [...((e.currentTarget as HTMLInputElement).files ?? [])];
  }

  async function runPreview(e: SubmitEvent) {
    e.preventDefault();
    if (!files.length) return;
    busy = 'preview';
    error = null;
    applied = null;
    preview = null;
    confirmText = '';
    showAll = false;
    try {
      if (unbound) {
        // The main file first: the one called unbound.conf, else the first chosen.
        const main = files.find((f) => f.name === 'unbound.conf') ?? files[0];
        const order = [main, ...files.filter((f) => f !== main)];
        preview = await api.unboundPreview(await Promise.all(order.map(async (f) => ({ name: f.name, text: await f.text() }))));
        return;
      }
      const q: { compare?: string; wrendns?: string; samples?: string } = {};
      if (compareOn && piholeAddr.trim()) {
        q.compare = piholeAddr.trim();
        if (ourAddr.trim()) q.wrendns = ourAddr.trim();
        // REQ: API-007 (ADR-941) — extra names join the sample: the import's own names and these.
        if (samplesText.trim()) q.samples = samplesText.trim();
      }
      preview = await api.piholePreview(files[0], q);
    } catch (err) {
      error = err;
    } finally {
      busy = '';
    }
  }

  async function apply() {
    if (!preview || confirmText !== 'IMPORT') return;
    busy = 'apply';
    error = null;
    try {
      applied = await (unbound ? api.unboundApply : api.piholeApply)(preview.planId);
      preview = null;
      files = [];
      if (fileInput) fileInput.value = '';
    } catch (err) {
      // A stale preview (409) or an expired plan (404) is said in the error; the preview stays until discarded.
      error = err;
    } finally {
      busy = '';
    }
  }

  async function discard() {
    if (!preview) return;
    busy = 'discard';
    error = null;
    try {
      await (unbound ? api.unboundDiscard : api.piholeDiscard)(preview.planId);
      preview = null;
      confirmText = '';
    } catch (err) {
      error = err;
    } finally {
      busy = '';
    }
  }
</script>

<section class="card" data-testid="{id}-import">
  {#if unbound}
    <h2>Import from Unbound<HelpButton id="unbound-import" /></h2>
    <p class="muted">
      Choose your unbound.conf and, together with it, the files it includes. They are read and checked, and nothing changes until
      you apply the preview.
    </p>
  {:else}
    <h2>Import from Pi-hole<HelpButton id="pihole-import" /></h2>
    <p class="muted">
      Upload a Teleporter export (in Pi-hole: Settings → Teleporter → Export; a .zip from v6, a .tar.gz from v5) or a
      gravity.db. The file is read and checked, and nothing changes until you apply the preview.
    </p>
  {/if}
  <form class="stack" onsubmit={runPreview}>
    <label class="field">{unbound ? 'unbound.conf and included files' : 'Pi-hole export'}
      <input
        type="file"
        required
        multiple={unbound}
        accept={unbound ? '.conf,text/plain' : ".zip,.gz,.tgz,.db,.sqlite,.sqlite3,application/zip,application/gzip,application/octet-stream"}
        bind:this={fileInput}
        onchange={pick}
        data-testid="{id}-file"
      />
    </label>
    {#if !unbound}<label class="check">
      <input type="checkbox" bind:checked={compareOn} data-testid="pihole-compare-toggle" />
      Compare a sample with a Pi-hole<HelpButton id="pihole-compare" />
    </label>{/if}
    {#if compareOn}
      <label class="field">Pi-hole address
        <input type="text" placeholder="192.168.1.251" autocomplete="off" bind:value={piholeAddr} data-testid="pihole-address" />
      </label>
      <label class="field">WrenDNS address (this node's resolver)
        <input type="text" placeholder="127.0.0.1:53" autocomplete="off" bind:value={ourAddr} data-testid="pihole-wrendns-address" />
      </label>
      <label class="field">Extra names to compare (comma-separated, optional)<HelpButton id="pihole-compare" />
        <input type="text" placeholder="example.com, nas.home" autocomplete="off" bind:value={samplesText} data-testid="pihole-samples" />
      </label>
    {/if}
    <div>
      <button type="submit" disabled={!files.length || busy !== ''} data-testid="{id}-preview">
        {busy === 'preview' ? 'Reading the export…' : 'Preview import'}
      </button>
    </div>
  </form>
  <ErrorNote error={error} />

  {#if applied}
    <div class="notice" role="status" data-testid="{id}-applied">
      Applied: {applied.added} added, {applied.changed} changed, {applied.skipped} skipped. Configuration version {applied.configVersion}.
      The Upstreams, Lists, Groups and Local DNS pages show the new entries.
    </div>
  {/if}

  {#if preview}
    <div class="stack" data-testid="{id}-preview-result">
      <h3>Preview of {unbound ? 'the Unbound configuration' : preview.source === 'v6' ? 'a Pi-hole v6 export' : 'a Pi-hole v5 export'}</h3>
      <p class="muted small">{preview.counts}</p>
      <p data-testid="{id}-summary">
        <strong>{preview.summary.add}</strong> to add · <strong>{preview.summary.change}</strong> to change ·
        <strong>{preview.summary.skip}</strong> skipped
      </p>

      {#if preview.notes.length}
        <details>
          <summary>What didn't carry over, and notes ({preview.notes.length})</summary>
          <ul>
            {#each preview.notes as n}<li>{n}</li>{/each}
          </ul>
        </details>
      {/if}

      <div class="table-wrap">
        <table>
          <thead><tr><th>Action</th><th>Kind</th><th>Name</th><th>Points to</th><th>Reason</th></tr></thead>
          <tbody>
            {#each shown as item, i (i)}
              <tr data-testid="{id}-item">
                <td>{item.action}</td>
                <td>{item.kind}</td>
                <td>{item.name}</td>
                <td data-testid="{id}-detail">{item.detail}</td>
                <td>{item.reason}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      {#if preview.itemsTotal > shown.length}
        <button type="button" class="ghost" onclick={() => (showAll = true)}>Show all {preview.itemsTotal} items</button>
      {/if}

      {#if preview.compare}
        <div data-testid="pihole-compare-result">
          <h4>Sample through both servers<HelpButton id="pihole-compare" /></h4>
          <p data-testid="pihole-compare-summary">
            Compared {preview.compare.names} names: {preview.compare.agree} agree, {differ(preview)} differ.
          </p>
          {#if preview.compare.differences.length}
            <div class="table-wrap">
              <table>
                <thead><tr><th>Name</th><th>Type</th><th>Pi-hole</th><th>WrenDNS</th></tr></thead>
                <tbody>
                  {#each preview.compare.differences as d (d.name + d.qtype)}
                    <tr>
                      <td>{d.name}</td>
                      <td>{d.qtype}</td>
                      <td>{d.pihole.rcode} {d.pihole.values.join(', ')}</td>
                      <td>{d.wrendns.rcode} {d.wrendns.values.join(', ')}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/if}
          {#each preview.compare.errors as e}
            <div class="notice" role="note">{e}</div>
          {/each}
        </div>
      {/if}

      <div class="stack">
        <label class="field">Type IMPORT to apply this preview
          <input type="text" autocomplete="off" bind:value={confirmText} data-testid="{id}-confirm" />
        </label>
        <div class="row">
          <button type="button" onclick={apply} disabled={confirmText !== 'IMPORT' || busy !== ''} data-testid="{id}-apply">
            {busy === 'apply' ? 'Applying…' : 'Apply this import'}
          </button>
          <button type="button" class="ghost" onclick={discard} disabled={busy !== ''} data-testid="{id}-discard">Discard</button>
        </div>
        <p class="muted small">
          The plan expires {dateTime(preview.expiresUnixSeconds)}. Applying writes the adds and changes as one configuration change, audited
          as import.{id}. Names the config files define are skipped.
        </p>
      </div>
    </div>
  {/if}
</section>
