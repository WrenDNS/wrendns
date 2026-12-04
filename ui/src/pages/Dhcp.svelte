<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: OPS-008, OPS-905, CLU-903, DSC-919, API-902, ADR-907 (T51.3 stages 1–3, ADR-1132) —
  // the DHCP page: wait banner, pool cards, guarded switch-on & typed safety-wait actions,
  // Check now probe, Leases tab, Reservations tab, and Conflicts and other servers tab.
  import { api, type S } from '../lib/api';
  import { can } from '../lib/session.svelte';
  import { poll } from '../lib/poll';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import GuardedChange from '../lib/components/GuardedChange.svelte';
  import HelpButton from '../lib/components/HelpButton.svelte';
  import DhcpPoolCard from '../lib/components/DhcpPoolCard.svelte';
  import DhcpPoolEditor from '../lib/components/DhcpPoolEditor.svelte';
  import DhcpReservations from '../lib/components/DhcpReservations.svelte';
  import DhcpLeases from '../lib/components/DhcpLeases.svelte';
  import DhcpConflicts from '../lib/components/DhcpConflicts.svelte';

  type PoolEntry = S['DhcpPoolEntry'];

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
  let checkBusy = $state(false);
  let checkError = $state<unknown>(null);
  let checkResult = $state<S['DhcpCheckResponse'] | null>(null);

  const admin = $derived(can('admin'));
  const poolStatuses = $derived(status?.pools ?? []);
  const statusByPool = $derived(new Map(poolStatuses.map((p) => [p.pool, p] as const)));
  const waitingPools = $derived(poolStatuses.filter((p) => p.wait != null));
  const waitingWl = $derived(poolStatuses.filter((p) => p.wait?.kind === 'Wl'));
  const anyServing = $derived(poolStatuses.some((p) => p.state === 'serving'));
  const ownLeaseCount = $derived(leases.filter((l) => l.source === 'dhcp').length);
  const activeLeaseCount = $derived(poolStatuses.reduce((sum, p) => sum + p.active, 0));
  const renewedWlTotal = $derived(waitingWl.reduce((sum, p) => sum + p.renewedInWait, 0));
  const seenAddresses = $derived(
    [
      ...new Set([
        ...(observations?.claims ?? []).map((c) => c.ip),
        ...(observations?.conflicts ?? []).map((c) => c.ip),
      ]),
    ].sort(),
  );
  const conflictBadgeCount = $derived(
    (observations?.serversCount ?? 0) +
      (observations?.conflictsCount ?? 0) +
      (observations?.routerOverlaps?.length ?? 0),
  );

  const fmtWait = (s: number) =>
    s <= 0
      ? 'ending now'
      : s >= 3600
        ? `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`
        : s >= 60
          ? `${Math.floor(s / 60)}m ${s % 60}s`
          : `${s}s`;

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

  async function runCheck() {
    checkBusy = true;
    checkError = null;
    try {
      checkResult = await api.dhcpCheckNow();
      await load();
    } catch (e) {
      checkError = e;
    } finally {
      checkBusy = false;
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

  {#if waitingPools.length > 0}
    <section class="notice warn dhcp-stack" role="status" data-testid="dhcp-wait-banner">
      <div class="row">
        <strong>DHCP safety wait active</strong>
        <HelpButton id="dhcp-wait-banner" />
      </div>
      <ul class="dhcp-list small">
        {#each waitingPools as p (p.pool)}
          {@const w = p.wait!}
          <li data-testid="dhcp-wait-item">
            <span class="mono">{p.pool}</span> — <span class="badge warn">{w.kind}</span>
            <span>{w.cause}</span>, ends in <strong class="mono">{fmtWait(w.endsInSecs)}</strong>
            <span class="muted">({p.askedUnanswered} asked unanswered, {p.renewedInWait} renewed in wait)</span>
          </li>
        {/each}
      </ul>
    </section>
  {/if}

  <p class="notice small" role="status" data-testid="dhcp-stage1-note">
    Pools start in listen-only mode on every start-up so WrenDNS can observe the LAN before serving.
    {#if pools}
      <span>
        <code>[dhcp] enabled</code> is {pools.enabled ? 'on' : 'off'}{pools.switchesSetByFile ? ' (set by file)' : ''}.
      </span>
    {/if}
  </p>

  <div class="tabs" role="tablist" aria-label="DHCP sections">
    {#each [
      ['pools', `Pools (${pools?.items.length ?? 0})`],
      ['leases', `Leases (${status && status.privacyLevel >= 2 && !admin ? activeLeaseCount : ownLeaseCount})`],
      ['reservations', `Reservations (${reservations?.items.length ?? 0})`],
      ['conflicts', `Conflicts and other servers (${conflictBadgeCount})`],
    ] as [id, label] (id)}
      <button
        type="button"
        role="tab"
        aria-selected={tab === id}
        class:active={tab === id}
        data-testid={`dhcp-tab-${id}`}
        onclick={() => (tab = id as typeof tab)}
      >
        {label}
      </button>
    {/each}
  </div>

  {#if tab === 'pools'}
    <section class="dhcp-stack" data-testid="dhcp-pools-tab">
      <div class="dhcp-bar">
        <div>
          <h2>Address pools</h2>
          <p class="muted small">
            Each pool defines one IPv4 subnet range and its DHCP options. Configuration files win.
          </p>
        </div>
        {#if admin}
          <button type="button" class="primary" data-testid="dhcp-add-pool" onclick={() => openPoolEditor(null)}>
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
        {@const enabled = pools?.enabled ?? false}
        {@const targetServe = !anyServing}
        <div class="pool-grid" data-testid="dhcp-admin-controls">
          <article class="card dhcp-stack" data-testid="dhcp-switch-on">
            <div class="card-head">
              <div>
                <h3>DHCP serving<HelpButton id="dhcp-serving" /></h3>
                <p class="muted small">
                  {anyServing
                    ? 'Serving DHCPv4 addresses. Switching off returns to listen-only and keeps leases.'
                    : 'Pools stay listen-only until switched on after safety checks pass.'}
                </p>
              </div>
              <span class="badge {anyServing ? 'ok' : 'info'}" data-testid="dhcp-serving-state">
                {anyServing ? 'serving' : 'listen-only'}
              </span>
            </div>
            <GuardedChange
              id="dhcp-serve"
              label={targetServe ? 'Switch DHCP serving on' : 'Switch DHCP serving off'}
              value={{ serve: targetServe }}
              startLabel={targetServe ? 'Switch DHCP serving on' : 'Switch DHCP serving off'}
              disabled={!enabled || (pools?.items.length ?? 0) === 0}
              onDone={load}
            />
          </article>

          <article class="card dhcp-stack" data-testid="dhcp-check-now">
            <div class="card-head">
              <div>
                <h3>Check for another DHCP server<HelpButton id="dhcp-check-now" /></h3>
                <p class="muted small">
                  Sends one DHCPDISCOVER from port 68 with this node's probe MAC to find a silent server.
                </p>
              </div>
              <button
                type="button"
                disabled={!enabled || checkBusy}
                data-testid="dhcp-check-now-btn"
                onclick={runCheck}
              >
                {checkBusy ? 'Checking…' : 'Check now'}
              </button>
            </div>
            <ErrorNote error={checkError} />
            {#if checkResult}
              <p
                class="notice {checkResult.servers.length > 0 ? 'warn' : 'ok'} small"
                role="status"
                data-testid="dhcp-check-now-result"
              >
                {#if checkResult.servers.length > 0}
                  DHCP server(s) answered: <strong class="mono">{checkResult.servers.join(', ')}</strong>.
                {:else}
                  No other DHCP server answered.
                {/if}
                Probe MAC: <span class="mono">{checkResult.probeMac}</span>.
              </p>
            {/if}
          </article>

          <article class="card dhcp-stack" data-testid="dhcp-typed-actions">
            <h3>Safety wait actions</h3>
            <div class="dhcp-stack" data-testid="dhcp-action-restored">
              <div>
                <h4>Lease store restored<HelpButton id="dhcp-store-restored" /></h4>
                <p class="muted small">
                  Start the long safety wait (Wl) after restoring a backup so no new address is handed out.
                </p>
              </div>
              <GuardedChange
                id="dhcp-store-restored"
                label="Lease store restored"
                startLabel="Mark lease store restored"
                disabled={!enabled}
                onDone={load}
              />
            </div>
            {#if waitingWl.length > 0}
              <div class="dhcp-stack" data-testid="dhcp-action-wait-end">
                <div>
                  <h4>End long wait (Wl) early<HelpButton id="dhcp-wait-end" /></h4>
                  <p class="muted small">
                    Pools: <span class="mono">{waitingWl.map((p) => p.pool).join(', ')}</span>.
                    Renewed: <strong class="mono" data-testid="dhcp-wait-renewed-total">{renewedWlTotal}</strong>.
                  </p>
                  <p class="muted small" data-testid="dhcp-wait-seen-addresses">
                    Addresses seen during wait:
                    {#if seenAddresses.length > 0}
                      <span class="mono">{seenAddresses.join(', ')}</span>
                    {:else}
                      none
                    {/if}
                  </p>
                </div>
                <GuardedChange
                  id="dhcp-wait-end"
                  label="End long wait (Wl) early"
                  startLabel="End long wait early"
                  disabled={!enabled}
                  onDone={load}
                />
              </div>
            {/if}
          </article>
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
  <DhcpPoolEditor
    entry={editingPool}
    onclose={() => {
      editorOpen = false;
      editingPool = null;
    }}
    onsaved={load}
  />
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
  .page :global(.dhcp-bar) {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--space-3);
    flex-wrap: wrap;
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
  :global(.dhcp-grid2) {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: var(--space-3);
  }
  :global(.dhcp-grid3) {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: var(--space-3);
  }
  :global(.dhcp-field) {
    display: grid;
    gap: var(--space-1);
    font-size: var(--type-body-sm-size);
  }
  :global(.dhcp-field input),
  :global(.dhcp-field textarea),
  :global(.dhcp-field select) {
    width: 100%;
  }
  :global(.dhcp-actions) {
    display: flex;
    gap: var(--space-2);
    justify-content: flex-end;
    padding-top: var(--space-2);
    border-top: 1px solid var(--border);
  }
</style>
