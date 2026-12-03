<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: OPS-008, OPS-905, CLU-903, DSC-919 (T51.3 stage 1, ADR-1132) — the DHCP page shell:
  // Pools and Reservations tabs. Stage 1 stores and validates pools and reservations only;
  // listen-only runtime cards, leases, conflicts and guarded switch-on join in stages 2 and 3.
  import { api, type S } from '../lib/api';
  import { can } from '../lib/session.svelte';
  import { poll } from '../lib/poll';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import HelpButton from '../lib/components/HelpButton.svelte';
  import DhcpPoolEditor from '../lib/components/DhcpPoolEditor.svelte';
  import DhcpReservations from '../lib/components/DhcpReservations.svelte';

  type PoolEntry = S['DhcpPoolEntry'];

  let pools = $state<S['DhcpPoolList'] | null>(null);
  let reservations = $state<S['DhcpReservationList'] | null>(null);
  let error = $state<unknown>(null);
  let tab = $state<'pools' | 'reservations'>('pools');

  let editorOpen = $state(false);
  let editingPool = $state<PoolEntry | null>(null);
  let confirmDelete = $state<string | null>(null);
  let deleteError = $state<unknown>(null);
  let busy = $state(false);

  const admin = $derived(can('admin'));

  async function load() {
    try {
      const [p, r] = await Promise.all([api.dhcpPools(), api.dhcpReservations()]);
      pools = p;
      reservations = r;
      error = null;
    } catch (e) {
      error = e;
    }
  }

  $effect(() => poll(load, 15_000));

  function openPoolEditor(entry: PoolEntry | null) {
    editingPool = entry;
    editorOpen = true;
  }

  function closePoolEditor() {
    editorOpen = false;
    editingPool = null;
  }

  async function removePool(name: string) {
    busy = true;
    deleteError = null;
    try {
      await api.deleteDhcpPool(name);
      confirmDelete = null;
      await load();
    } catch (e) {
      deleteError = e;
    } finally {
      busy = false;
    }
  }
</script>

<div class="page" data-testid="dhcp-page">
  <h1>DHCP<HelpButton id="dhcp" /></h1>
  <ErrorNote {error} />

  <p class="notice small" role="status" data-testid="dhcp-stage1-note">
    Pools and reservations are stored and validated here. No DHCP address is served by this build:
    the listen-only runtime and guarded switch-on are not active yet.
    {#if pools}
      <span>
        Configuration flag <code>[dhcp] enabled</code> is {pools.enabled ? 'on' : 'off'}
        {#if pools.switchesSetByFile}
          (set by file)
        {/if}
        .
      </span>
    {/if}
  </p>

  <div class="tabs" role="tablist" aria-label="DHCP sections">
    <button
      type="button"
      role="tab"
      aria-selected={tab === 'pools'}
      class:active={tab === 'pools'}
      data-testid="dhcp-tab-pools"
      onclick={() => (tab = 'pools')}
    >
      Pools ({pools?.items.length ?? 0})
    </button>
    <button
      type="button"
      role="tab"
      aria-selected={tab === 'reservations'}
      class:active={tab === 'reservations'}
      data-testid="dhcp-tab-reservations"
      onclick={() => (tab = 'reservations')}
    >
      Reservations ({reservations?.items.length ?? 0})
    </button>
  </div>

  {#if tab === 'pools'}
    <section class="pools-section" data-testid="dhcp-pools-tab">
      <div class="bar">
        <div>
          <h2>Address pools</h2>
          <p class="muted small">
            Each pool defines one IPv4 subnet range and its DHCP options. Entries defined in the configuration files win.
          </p>
        </div>
        {#if admin}
          <button
            type="button"
            class="primary"
            data-testid="dhcp-add-pool"
            onclick={() => openPoolEditor(null)}
          >
            Add pool
          </button>
        {/if}
      </div>

      <ErrorNote error={deleteError} />

      {#if !pools || pools.items.length === 0}
        <p class="muted small">No DHCP pools configured yet.</p>
      {:else}
        <div class="pool-grid">
          {#each pools.items as entry (entry.pool.name)}
            {@const p = entry.pool}
            {@const pname = p.name ?? ''}
            <article class="card pool-card" data-testid="dhcp-pool-card">
              <div class="card-head">
                <div>
                  <h3 class="mono">{pname}</h3>
                  <div class="muted small mono">{p.network}</div>
                </div>
                <div class="badges">
                  {#if entry.setByFile}
                    <span class="badge" data-testid="dhcp-pool-set-by-file">set by file</span>
                  {:else}
                    <span class="badge">API</span>
                  {/if}
                </div>
              </div>

              <dl class="meta small">
                <div>
                  <dt>Range</dt>
                  <dd class="mono">{p.range_start} – {p.range_end}</dd>
                </div>
                <div>
                  <dt>Lease time</dt>
                  <dd class="mono">
                    {p.lease_time_secs ?? 86400} s
                    {#if p.previous_lease_time_secs}
                      <span class="muted">(prev {p.previous_lease_time_secs} s)</span>
                    {/if}
                  </dd>
                </div>
                <div>
                  <dt>MCLT</dt>
                  <dd class="mono">
                    {p.mclt_secs ?? 900} s
                    {#if p.previous_mclt_secs}
                      <span class="muted">(prev {p.previous_mclt_secs} s)</span>
                    {/if}
                  </dd>
                </div>
                {#if p.router}
                  <div>
                    <dt>Router</dt>
                    <dd class="mono">{p.router}</dd>
                  </div>
                {/if}
                {#if p.domain}
                  <div>
                    <dt>Domain</dt>
                    <dd class="mono">{p.domain}</dd>
                  </div>
                {/if}
                {#if p.dns && p.dns.length > 0}
                  <div>
                    <dt>DNS</dt>
                    <dd class="mono">{p.dns.join(', ')}</dd>
                  </div>
                {/if}
                {#if p.exclusions && p.exclusions.length > 0}
                  <div>
                    <dt>Exclusions</dt>
                    <dd class="mono">{p.exclusions.join(', ')}</dd>
                  </div>
                {/if}
              </dl>

              {#if admin}
                <div class="card-actions">
                  {#if entry.setByFile}
                    <span class="muted small">Defined in configuration files (read-only here).</span>
                  {:else if confirmDelete === pname}
                    <button
                      type="button"
                      class="danger"
                      disabled={busy}
                      onclick={() => void removePool(pname)}
                    >
                      Confirm delete
                    </button>
                    <button type="button" disabled={busy} onclick={() => (confirmDelete = null)}>
                      Cancel
                    </button>
                  {:else}
                    <button type="button" onclick={() => openPoolEditor(entry)}>Edit</button>
                    <button type="button" onclick={() => (confirmDelete = pname)}>Delete</button>
                  {/if}
                </div>
              {/if}
            </article>
          {/each}
        </div>
      {/if}
    </section>
  {:else}
    <DhcpReservations
      items={reservations?.items ?? []}
      {admin}
      hasPools={(pools?.items.length ?? 0) > 0}
      onchanged={load}
    />
  {/if}
</div>

{#if editorOpen}
  <DhcpPoolEditor entry={editingPool} onclose={closePoolEditor} onsaved={load} />
{/if}

<style>
  .tabs {
    display: flex;
    gap: var(--space-2);
    border-bottom: 1px solid var(--border);
    padding-bottom: var(--space-2);
  }
  .tabs button.active {
    background: var(--surface);
    border-color: var(--border-strong);
    font-weight: 600;
  }
  .pools-section {
    display: grid;
    gap: var(--space-3);
  }
  .bar {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--space-3);
    flex-wrap: wrap;
  }
  .bar h2 {
    margin: 0;
  }
  .bar p {
    margin: var(--space-1) 0 0;
  }
  .pool-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(320px, 1fr));
    gap: var(--space-3);
  }
  .pool-card {
    display: grid;
    gap: var(--space-3);
    align-content: start;
  }
  .card-head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: var(--space-2);
  }
  .card-head h3 {
    margin: 0;
  }
  .meta {
    display: grid;
    gap: var(--space-1);
    margin: 0;
  }
  .meta > div {
    display: flex;
    justify-content: space-between;
    gap: var(--space-2);
  }
  .meta dt {
    color: var(--ink-muted);
  }
  .meta dd {
    margin: 0;
    text-align: right;
  }
  .card-actions {
    display: flex;
    gap: var(--space-2);
    padding-top: var(--space-2);
    border-top: 1px solid var(--border);
  }
</style>
