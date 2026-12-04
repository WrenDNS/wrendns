<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: OPS-008, OPS-905, CLU-903, DSC-919 (T51.3 stages 1-2, ADR-1132) — the DHCP page:
  // wait banner, pool cards (configured settings + live listen-only status), Leases tab,
  // Reservations tab, and Conflicts and other servers tab.
  import { api, type S } from '../lib/api';
  import { can } from '../lib/session.svelte';
  import { poll } from '../lib/poll';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import HelpButton from '../lib/components/HelpButton.svelte';
  import DhcpPoolCard from '../lib/components/DhcpPoolCard.svelte';
  import DhcpPoolEditor from '../lib/components/DhcpPoolEditor.svelte';
  import DhcpReservations from '../lib/components/DhcpReservations.svelte';
  import DhcpLeases from '../lib/components/DhcpLeases.svelte';
  import DhcpConflicts from '../lib/components/DhcpConflicts.svelte';
  import DhcpWaitBanner from '../lib/components/DhcpWaitBanner.svelte';
  import DhcpSwitchOn from '../lib/components/DhcpSwitchOn.svelte';
  import DhcpTypedActions from '../lib/components/DhcpTypedActions.svelte';
  import DhcpCheckNow from '../lib/components/DhcpCheckNow.svelte';

  type PoolEntry = S['DhcpPoolEntry'];
  type PoolStatus = S['DhcpPoolStatusInfo'];

  let pools = $state<S['DhcpPoolList'] | null>(null);
  let reservations = $state<S['DhcpReservationList'] | null>(null);
  let status = $state<S['DhcpStatusResponse'] | null>(null);
  let observations = $state<S['DhcpObservationsResponse'] | null>(null);
  let leases = $state<S['DhcpLease'][]>([]);
  let error = $state<unknown>(null);
  let tab = $state<'pools' | 'leases' | 'reservations' | 'conflicts'>('pools');

  let editorOpen = $state(false);
  let editingPool = $state<PoolEntry | null>(null);
  let confirmDelete = $state<string | null>(null);
  let deleteError = $state<unknown>(null);
  let busy = $state(false);

  const admin = $derived(can('admin'));

  const statusByPool = $derived.by(() => {
    const map = new Map<string, PoolStatus>();
    for (const p of status?.pools ?? []) {
      map.set(p.pool, p);
    }
    return map;
  });

  const ownLeaseCount = $derived(leases.filter((l) => l.source === 'dhcp').length);
  const activeLeaseCount = $derived(
    (status?.pools ?? []).reduce((sum, p) => sum + p.active, 0),
  );
  const conflictBadgeCount = $derived(
    (observations?.serversCount ?? 0) +
      (observations?.conflictsCount ?? 0) +
      (observations?.routerOverlaps?.length ?? 0),
  );

  async function load() {
    try {
      const [p, r, st, obs, ls] = await Promise.all([
        api.dhcpPools(),
        api.dhcpReservations(),
        api.dhcpStatus().catch(() => null),
        api.dhcpObservations().catch(() => null),
        api.dhcpLeases().catch(() => ({ items: [] as S['DhcpLease'][] })),
      ]);
      pools = p;
      reservations = r;
      status = st;
      observations = obs;
      leases = ls.items ?? [];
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

  {#if status?.bindError}
    <p class="notice warn small" role="status" data-testid="dhcp-bind-error-banner">
      DHCP listener is off: {status.bindError}. DNS service is unaffected.
    </p>
  {/if}

  <DhcpWaitBanner pools={status?.pools ?? []} />

  <p class="notice small" role="status" data-testid="dhcp-stage1-note">
    Pools start in listen-only mode on every start-up so WrenDNS can observe the LAN before
    serving.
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
      aria-selected={tab === 'leases'}
      class:active={tab === 'leases'}
      data-testid="dhcp-tab-leases"
      onclick={() => (tab = 'leases')}
    >
      Leases ({status && status.privacyLevel >= 2 && !admin ? activeLeaseCount : ownLeaseCount})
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
    <button
      type="button"
      role="tab"
      aria-selected={tab === 'conflicts'}
      class:active={tab === 'conflicts'}
      data-testid="dhcp-tab-conflicts"
      onclick={() => (tab = 'conflicts')}
    >
      Conflicts and other servers ({conflictBadgeCount})
    </button>
  </div>

  {#if tab === 'pools'}
    <section class="pools-section" data-testid="dhcp-pools-tab">
      <div class="bar">
        <div>
          <h2>Address pools</h2>
          <p class="muted small">
            Each pool defines one IPv4 subnet range and its DHCP options. Entries defined in the
            configuration files win.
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
            {@const pname = entry.pool.name ?? ''}
            <DhcpPoolCard
              {entry}
              status={statusByPool.get(pname) ?? null}
              {admin}
              confirmDelete={confirmDelete === pname}
              {busy}
              onedit={() => openPoolEditor(entry)}
              onaskdelete={() => (confirmDelete = pname)}
              onconfirmdelete={() => void removePool(pname)}
              oncanceldelete={() => (confirmDelete = null)}
            />
          {/each}
        </div>
      {/if}

      {#if admin}
        <div class="pool-grid" data-testid="dhcp-admin-controls">
          <DhcpSwitchOn
            {status}
            enabled={pools?.enabled ?? false}
            hasPools={(pools?.items.length ?? 0) > 0}
            onchanged={load}
          />
          <DhcpCheckNow enabled={pools?.enabled ?? false} onchecked={load} />
          <DhcpTypedActions
            {status}
            {observations}
            enabled={pools?.enabled ?? false}
            onchanged={load}
          />
        </div>
      {/if}
    </section>
  {:else if tab === 'leases'}
    <DhcpLeases
      {leases}
      privacyLevel={status?.privacyLevel ?? 0}
      {admin}
      activeCount={activeLeaseCount}
      onchanged={load}
    />
  {:else if tab === 'reservations'}
    <DhcpReservations
      items={reservations?.items ?? []}
      {admin}
      hasPools={(pools?.items.length ?? 0) > 0}
      onchanged={load}
    />
  {:else}
    <DhcpConflicts {observations} />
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
    flex-wrap: wrap;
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
  .page :global(.dhcp-stack) {
    display: grid;
    gap: var(--space-3);
    align-content: start;
  }
  .page :global(.dhcp-stack h3),
  .page :global(.dhcp-stack h4),
  .page :global(.dhcp-bar h2) {
    margin: 0;
  }
  .page :global(.dhcp-bar p) {
    margin: var(--space-1) 0 0;
  }
  .page :global(.dhcp-list) {
    margin: 0;
    padding-left: var(--space-4);
    display: grid;
    gap: var(--space-1);
  }
  .page :global(.dhcp-meta) {
    display: grid;
    gap: var(--space-1);
    margin: 0;
  }
  .page :global(.dhcp-meta > div) {
    display: flex;
    justify-content: space-between;
    gap: var(--space-2);
  }
  .page :global(.dhcp-meta dt) {
    color: var(--ink-muted);
  }
  .page :global(.dhcp-meta dd) {
    margin: 0;
    text-align: right;
  }
</style>
