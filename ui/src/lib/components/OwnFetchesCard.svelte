<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: UPS-009, OBS-902, API-901 (T26.8, ADR-1122 section 7, owner decision 2026-11-29) — Settings, Upstreams: whether the
  // node's own downloads (lists, the GeoIP database, update checks, alert and sink endpoints, provider and router
  // clients) skip its own block lists. On by default. The setting is `[filter] own_fetches_bypass_lists`, a field of
  // the shared `filter` entry, so a save sends the entry's other fields back as they were read.
  import { api, type S } from '../api';
  import { can } from '../session.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  let entry = $state<S['ConfigEntry'] | null>(null);
  let error = $state<unknown>(null);
  let notice = $state('');
  let busy = $state(false);
  let bypass = $state(true);

  const writable = $derived(can('operator'));
  const defs = $derived((entry?.definition ?? {}) as Record<string, unknown>);
  const fileSet = $derived(entry?.setByFile ?? []);
  const locked = $derived(fileSet.includes('own_fetches_bypass_lists'));
  // The server leaves the key out while it is on (the default).
  const stored = $derived(defs.own_fetches_bypass_lists !== false);
  const dirty = $derived(bypass !== stored);

  async function load() {
    try {
      entry = (await api.configEntries('filter')).items[0] ?? null;
      bypass = (entry?.definition as Record<string, unknown> | undefined)?.own_fetches_bypass_lists !== false;
      error = null;
    } catch (e) {
      error = e;
    }
  }
  $effect(() => {
    void load();
  });

  async function save() {
    busy = true;
    notice = '';
    try {
      // A write replaces the whole entry: carry the other editable fields as they were read.
      const body: Record<string, unknown> = {};
      for (const k of ['refresh_secs', 'stale_after_days', 'entry_budget', 'ads_tier']) if (defs[k] !== undefined) body[k] = defs[k];
      body.own_fetches_bypass_lists = bypass;
      for (const k of fileSet) delete body[k];
      await api.putEntry('filter-settings', 'default', body, false);
      notice = bypass
        ? "Saved. The node's own downloads skip its block lists."
        : "Saved. The node's own downloads now follow its block lists, and one that fails because of them names the list.";
      error = null;
      await load();
    } catch (e) {
      error = e;
    } finally {
      busy = false;
    }
  }
</script>

<section class="card" data-testid="own-fetches-card">
  <h2>The node's own downloads<HelpButton id="own-fetches" /></h2>
  <p class="muted small">
    The node downloads lists, the GeoIP database and update information, and calls alert, sink, DNS provider and router
    servers. It finds those servers through your upstream servers and the system's name servers.
  </p>
  <ErrorNote {error} />
  {#if notice}<p class="notice ok small" role="status" data-testid="own-fetches-notice">{notice}</p>{/if}
  {#if entry}
    <label class="check">
      <input type="checkbox" bind:checked={bypass} disabled={!writable || locked || busy} data-testid="own-fetches-bypass" />
      Skip this node's own block lists for its own downloads
    </label>
    <p class="muted small">
      Off: they follow the block lists, which is right when you block on purpose a host the node itself contacts, and a download
      that fails because of a list says which list and offers "Allow this name".{#if locked} <span class="muted">(set by file)</span>{/if}
    </p>
    {#if writable && !locked}
      <div class="row"><button class="primary" disabled={!dirty || busy} onclick={save} data-testid="own-fetches-save">Save</button></div>
    {/if}
  {/if}
</section>
