<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: OBS-902, NFR-001, NFR-003, API-901 (T26.10) - one of the MaxMind-format databases (City Lite or
  // ASN Lite) in the GeoIP card: its own status, and for an admin Check size, Download and Delete.
  // Like the country file, it is checked before anything is written (the size and the space), goes to
  // disk as it arrives, and is read in full (the tree) before it replaces the one in use.
  import { api, type GeoipEdition as EditionId, type S } from '../api';
  import ErrorNote from './ErrorNote.svelte';
  import AllowOwnFetch from './AllowOwnFetch.svelte';
  import { STATE_WORDS, errorWord, when, size, percent, EDITIONS } from '../geoip';

  let {
    edition,
    entry,
    isAdmin,
    locked,
    onchange,
  }: {
    edition: Exclude<EditionId, 'country'>;
    entry: S['GeoipEditionStatus'] | undefined;
    isAdmin: boolean;
    /** The form has changes that are not saved: the actions wait for the save. */
    locked: boolean;
    onchange: () => void | Promise<void>;
  } = $props();

  const info = $derived(EDITIONS.find((e) => e.id === edition));
  const id = $derived(edition === 'city' ? 'city' : 'owner');
  let error = $state<unknown>(null);
  let notice = $state('');
  let busy = $state(false);
  let checking = $state(false);
  let checked = $state<S['GeoipCheck'] | null>(null);
  let confirmDelete = $state(false);
  let uploading = $state(false);
  let uploadLoaded = $state(0);
  let uploadTotal = $state(0);
  let uploadInput = $state<HTMLInputElement>();

  async function onUploadFile(e: Event) {
    const input = e.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    if (!file) return;
    uploading = true;
    uploadLoaded = 0;
    uploadTotal = file.size;
    notice = '';
    try {
      await api.geoipUpload(edition, file, (loaded, total) => {
        uploadLoaded = loaded;
        uploadTotal = total;
      });
      checked = null;
      error = null;
      notice = `Uploaded and verified ${file.name}.`;
      await onchange();
    } catch (err) {
      error = err;
    } finally {
      uploading = false;
    }
  }

  async function check() {
    checking = true;
    notice = '';
    try {
      checked = await api.geoipCheck(edition);
      error = null;
    } catch (e) {
      error = e;
    } finally {
      checking = false;
    }
  }
  async function updateNow() {
    busy = true;
    notice = '';
    try {
      await api.geoipUpdate(edition);
      error = null;
      notice = 'Downloading now. The state below follows it.';
      await onchange();
    } catch (e) {
      error = e;
    } finally {
      busy = false;
    }
  }
  async function remove() {
    busy = true;
    notice = '';
    try {
      await api.geoipDelete(edition);
      confirmDelete = false;
      checked = null;
      error = null;
      notice = 'Deleted. Nothing is fetched for this database until an admin presses Download.';
      await onchange();
    } catch (e) {
      error = e;
    } finally {
      busy = false;
    }
  }
</script>

{#if entry && entry.enabled}
  <section class="edition" data-testid={`geoip-${id}`} data-state={entry.state} aria-label={`${info?.title ?? edition} database`}>
    <h3>{info?.title} database <span class="muted small">({entry.databaseType ?? info?.product})</span></h3>
    <ErrorNote {error} />
    {#if notice}<p class="notice small" role="status" data-testid={`geoip-${id}-notice`}>{notice}</p>{/if}
    <dl class="sys">
      <dt>State</dt>
      <dd data-testid={`geoip-${id}-state`}>{STATE_WORDS[entry.state] ?? entry.state}</dd>
      {#if entry.sourceMonth}<dt>Source month</dt><dd data-testid={`geoip-${id}-month`}>{entry.sourceMonth}{entry.old ? ' (old: more than 90 days)' : ''}</dd>{/if}
      {#if entry.updatedAt}<dt>Built</dt><dd data-testid={`geoip-${id}-updated`}>{when(entry.updatedAt)}</dd>{/if}
      {#if entry.sizeBytes > 0}
        <dt>On disk</dt>
        <dd data-testid={`geoip-${id}-size`}>{size(entry.sizeBytes)}{entry.nodeCount ? `, ${entry.nodeCount.toLocaleString()} tree nodes of ${entry.recordSize} bits` : ''}</dd>
      {/if}
      {#if entry.databaseType}<dt>Kind</dt><dd data-testid={`geoip-${id}-type`}>{entry.databaseType}</dd>{/if}
      {#if entry.state === 'downloading' && (entry.downloadTotalBytes ?? 0) > 0}
        <dt>Downloaded</dt>
        <dd data-testid={`geoip-${id}-progress`}>{size(entry.downloadedBytes ?? 0)} of {size(entry.downloadTotalBytes ?? 0)} ({percent(entry.downloadedBytes ?? 0, entry.downloadTotalBytes ?? 0)}%)</dd>
      {/if}
      {#if entry.nextCheckAt}<dt>Next check</dt><dd data-testid={`geoip-${id}-next`}>{when(entry.nextCheckAt)}</dd>{/if}
      {#if entry.lastError === 'blocked_by_own_list' && entry.blockedHost && entry.blockedList}
        <dt>Last error</dt>
        <dd class="warn-text" data-testid={`geoip-${id}-error`}><code>{entry.lastError}</code>: <AllowOwnFetch host={entry.blockedHost} list={entry.blockedList} testid={`geoip-${id}-own-block`} /> The previous database, if there is one, is kept.</dd>
      {:else if entry.lastError}
        <dt>Last error</dt>
        <dd class="warn-text" data-testid={`geoip-${id}-error`}><code>{entry.lastError}</code>: {errorWord(entry.lastError) ?? 'not accepted'}.{#if entry.lastErrorDetail} <span data-testid={`geoip-${id}-error-detail`}>{entry.lastErrorDetail}.</span>{/if} The previous database, if there is one, is kept.</dd>
      {/if}
    </dl>
    {#if checked}
      <dl class="sys" data-testid={`geoip-${id}-check`} data-ok={checked.ok}>
        <dt>Download</dt>
        <dd data-testid={`geoip-${id}-check-size`}>{checked.sizeBytes != null ? size(checked.sizeBytes) : 'the source does not say how long the file is'}{checked.url ? ` from ${checked.url}` : ''}</dd>
        {#if checked.needBytes != null}
          <dt>Needs</dt>
          <dd data-testid={`geoip-${id}-check-need`}>{size(checked.needBytes)} free (the download, about {size(checked.inflatedEstimateBytes ?? 0)} unpacked, the old file if kept, and {size(checked.minFreeBytes ?? 0)} to keep free)</dd>
        {/if}
        <dt>Free</dt>
        <dd>{checked.freeChecked && checked.freeBytes != null ? size(checked.freeBytes) : 'not checked on this system'} in {checked.dir}{checked.dirWritable ? '' : ' (this node cannot write there)'}</dd>
        <dt>Verdict</dt>
        {#if checked.ok}
          <dd data-testid={`geoip-${id}-check-verdict`}>The install can go ahead: press Download.</dd>
        {:else}
          <dd class="warn-text" data-testid={`geoip-${id}-check-verdict`}><code>{checked.code ?? 'failed'}</code>: {errorWord(checked.code) ?? 'the install would not be accepted'}.{#if checked.detail} {checked.detail}.{/if}</dd>
        {/if}
      </dl>
    {/if}
    {#if isAdmin}
      <div class="row">
        <button type="button" disabled={busy || checking || uploading || entry.state === 'downloading' || locked} onclick={check} data-testid={`geoip-${id}-check-btn`}>Check size</button>
        <button type="button" disabled={busy || uploading || entry.state === 'downloading' || !checked?.ok || locked} onclick={updateNow} data-testid={`geoip-${id}-update`} title={checked?.ok ? '' : 'Check the size first'}>Download</button>
        <button type="button" disabled={busy || uploading || entry.state === 'downloading'} onclick={() => uploadInput?.click()} data-testid={`geoip-${id}-upload-btn`}>Upload file</button>
        <input type="file" accept=".mmdb,.gz,.tar.gz,.tgz" bind:this={uploadInput} onchange={onUploadFile} hidden data-testid={`geoip-${id}-upload-input`} />
        {#if uploading}
          <span class="small muted" data-testid={`geoip-${id}-upload-progress`}>{size(uploadLoaded)} of {size(uploadTotal)} ({percent(uploadLoaded, uploadTotal)}%)</span>
        {/if}
        {#if !confirmDelete}
          <button type="button" disabled={busy || uploading || entry.sizeBytes === 0 || entry.state === 'downloading'} onclick={() => (confirmDelete = true)} data-testid={`geoip-${id}-delete`}>Delete database</button>
        {:else}
          <span class="row" role="group" aria-label={`Confirm deleting the ${info?.title.toLowerCase()} database`}>
            <span class="small">Delete the {info?.title.toLowerCase()} database on this node?</span>
            <button type="button" class="danger" disabled={busy} onclick={remove} data-testid={`geoip-${id}-delete-confirm`}>Delete it</button>
            <button type="button" onclick={() => (confirmDelete = false)} data-testid={`geoip-${id}-delete-cancel`}>Keep it</button>
          </span>
        {/if}
      </div>
    {/if}
  </section>
{/if}

<style>
  .edition {
    display: grid;
    gap: 8px;
    border-top: 1px solid var(--border, currentColor);
    padding-top: 10px;
  }
  .edition h3 {
    margin: 0;
    font-size: 1rem;
  }
  .sys {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: 6px 16px;
    margin: 0;
  }
  .sys dt {
    color: var(--muted);
  }
  .sys dd {
    margin: 0;
    word-break: break-word;
  }
  .warn-text {
    color: var(--warn-strong);
  }
</style>
