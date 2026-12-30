<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-919 (ADR-1242) — Settings → Companions: how companions find WrenDNS by themselves. Whether it is on, the
  // names that lead here, which of them a record of the admin's own has, and the shared name of the nodes.
  // Both settings are fields of `[local]`; the others of that entry are sent back as they were read.
  import { api, type S } from '../api';
  import { can } from '../session.svelte';
  import { uiData } from '../ui-data.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  let { discovery: d }: { discovery: S['NameGrantDiscovery'] } = $props();

  const words = $derived(uiData.companionNames.discovery ?? {});
  const writable = $derived(can('operator'));
  let entry = $state<S['ConfigEntry'] | null>(null);
  let etag: string | undefined;
  let shared = $state('');
  let error = $state<unknown>(null);
  let saved = $state(false);
  let busy = $state(false);
  const defs = $derived((entry?.definition ?? {}) as Record<string, unknown>);
  const fixed = (k: string) => entry?.setByFile?.includes(k) ?? false;
  const nameNow = $derived(typeof defs.shared_name === 'string' ? defs.shared_name : '');
  const on = $derived(defs.companion_discovery !== false);

  async function load() {
    try {
      const r = await api.configEntriesVersioned('local');
      entry = r.items[0] ?? null;
      etag = r.etag;
      shared = nameNow;
    } catch (e) {
      error = e;
    }
  }
  $effect(() => {
    void load();
  });

  async function save(change: Record<string, unknown>) {
    busy = true;
    error = null;
    saved = false;
    try {
      // Read again, and refused when somebody writes in between: the card for device names has the same entry.
      await load();
      const body = { ...defs, ...change };
      for (const k of entry?.setByFile ?? []) delete body[k];
      await api.putEntry('local-settings', 'default', body, false, undefined, etag);
      await load();
      saved = true;
    } catch (e) {
      error = e;
    } finally {
      busy = false;
    }
  }
</script>

<div class="stack" data-testid="discovery">
  <div class="row">
    <h4>How companions find WrenDNS <HelpButton id="companion-discovery" /></h4>
    <span class="badge" class:ok={d.state === 'on'} data-testid="discovery-state">{d.state === 'on' ? 'On' : d.state === 'off' ? 'Off' : 'Not answered'}</span>
  </div>
  <p class="small muted">{words.states?.[d.state]}</p>
  {#if d.state === 'on'}
    <dl class="sys small" data-testid="discovery-facts">
      <dt>Name</dt>
      <dd class="mono">{d.names?.[0]}{d.addresses?.length ? ` (${d.addresses.join(', ')})` : ''}</dd>
      <dt>Leads to</dt>
      <dd class="mono">{d.targets?.join(', ')}</dd>
      <dt>Companions in the list</dt>
      <dd>{d.services?.join(', ') || 'none'}</dd>
    </dl>
  {/if}
  {#if d.ownRecords?.length}
    <p class="notice small" data-testid="discovery-own"><strong>Your own record is answered for</strong> <code>{d.ownRecords.join(', ')}</code>. {words.own}</p>
  {/if}
  {#if d.overWildcard && d.state === 'on'}
    <p class="small muted" data-testid="discovery-wildcard">{words.wildcard}</p>
  {/if}
  {#if d.sharedNameUnknown}
    <p class="notice warn small" data-testid="discovery-unknown"><strong>The shared name has no record.</strong> {words.unknown} <a href="#/local-dns">Local DNS</a></p>
  {/if}
  {#if writable && entry}
    <label class="check-line small">
      <input
        type="checkbox"
        checked={on}
        disabled={busy || fixed('companion_discovery')}
        onchange={(e) => {
          const want = e.currentTarget.checked;
          // The box shows what is stored.
          e.currentTarget.checked = on;
          void save({ companion_discovery: want });
        }}
        data-testid="discovery-on"
      />
      <span>Let companions find WrenDNS by themselves{fixed('companion_discovery') ? ' (set by the configuration file)' : ''}</span>
    </label>
    <form
      class="row-end"
      onsubmit={(e) => {
        e.preventDefault();
        void save({ shared_name: shared.trim().toLowerCase() || null });
      }}
    >
      <label class="small">
        Shared name of your nodes (optional)
        <input class="mono" bind:value={shared} placeholder="dns.home.example.net" autocomplete="off" spellcheck="false" readonly={fixed('shared_name')} data-testid="discovery-shared" />
      </label>
      <button class="small" disabled={busy || fixed('shared_name') || shared.trim().toLowerCase() === nameNow} data-testid="discovery-save">Save</button>
    </form>
    <p class="small muted">{fixed('shared_name') ? 'Set by the configuration file: change it there.' : words.shared}</p>
  {/if}
  <ErrorNote {error} />
  <div role="status">{#if saved}<p class="notice ok small" data-testid="discovery-saved">Saved. The names change within about 10 seconds.</p>{/if}</div>
</div>
