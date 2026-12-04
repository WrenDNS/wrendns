<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: OPS-008, OPS-905, CLU-903, DSC-919, API-902, ADR-907, ADR-102 (T51.3 stages 1–3, ADR-1132) —
  // the DHCP page: wait banner, pool cards, guarded switch-on & typed safety-wait actions,
  // Check now probe, Leases tab (with Reserve/Release), Reservations tab, and Conflicts tab.
  import { api, type S } from '../lib/api';
  import { can } from '../lib/session.svelte';
  import { poll } from '../lib/poll';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import GuardedChange from '../lib/components/GuardedChange.svelte';
  import HelpButton from '../lib/components/HelpButton.svelte';
  import DhcpPoolEditor from '../lib/components/DhcpPoolEditor.svelte';
  import DhcpReservations from '../lib/components/DhcpReservations.svelte';

  type PoolEntry = S['DhcpPoolEntry'];
  type PoolStatus = S['DhcpPoolStatusInfo'];
  type Lease = S['DhcpLease'];

  const STATE_LABEL: Record<string, string> = { serving: 'serving', listen_only: 'listen-only', off: 'off' };
  const STATE_CLASS: Record<string, string> = { serving: 'ok', listen_only: 'info' };
  const HELD_BACK: Record<string, string> = {
    listen_only_at_start: 'Listen-only until switched on',
    minimum_listen_only: 'Waiting for minimum listen-only time',
    other_server_seen: 'Another DHCP server was seen on this network',
    unifi_overlap: 'Overlaps a router network with DHCP enabled',
    waiting: 'Safety wait in progress',
    store_not_checked: 'Lease store is not checked or current',
    not_active: 'This node is not the active DHCP node',
    unreadable: 'Socket or lease store unavailable',
  };

  let pools = $state<S['DhcpPoolList'] | null>(null);
  let reservations = $state<S['DhcpReservationList'] | null>(null);
  let status = $state<S['DhcpStatusResponse'] | null>(null);
  let observations = $state<S['DhcpObservationsResponse'] | null>(null);
  let leases = $state<Lease[]>([]);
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

  let busyMac = $state<string | null>(null);
  let confirmRelease = $state<string | null>(null);
  let leaseError = $state<unknown>(null);
  let leaseNotice = $state('');

  const admin = $derived(can('admin'));
  const priv = $derived(status?.privacyLevel ?? 0);
  const poolStatuses = $derived(status?.pools ?? []);
  const statusByPool = $derived(new Map(poolStatuses.map((p) => [p.pool, p] as const)));
  const waitingPools = $derived(poolStatuses.filter((p) => p.wait != null));
  const waitingWl = $derived(poolStatuses.filter((p) => p.wait?.kind === 'Wl'));
  const anyServing = $derived(poolStatuses.some((p) => p.state === 'serving'));
  const ownLeases = $derived(leases.filter((l) => l.source === 'dhcp'));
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

  const fmtDur = (s: number, zero = '0s') =>
    s <= 0
      ? zero
      : s >= 3600
        ? `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`
        : s >= 60
          ? `${Math.floor(s / 60)}m ${s % 60}s`
          : `${s}s`;
  const ago = (s: number) =>
    s < 60
      ? `${s}s ago`
      : s < 3600
        ? `${Math.floor(s / 60)}m ago`
        : `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m ago`;
  const fmtEnd = (u: number) => {
    if (!u) return '–';
    const d = new Date(u * 1000);
    return Number.isNaN(d.getTime()) ? '–' : d.toLocaleString();
  };

  function poolRows(entry: PoolEntry, st: PoolStatus | null): [string, string, string?][] {
    const p = entry.pool;
    const out: [string, string, string?][] = [['Range', `${p.range_start} – ${p.range_end}`]];
    if (st) {
      out.push(['Use', `${st.active} / ${st.total}`, 'dhcp-pool-usage']);
      if (st.activeNode) out.push(['Active node', st.activeNode, 'dhcp-pool-active-node']);
      if (st.wait) {
        out.push([`Wait (${st.wait.kind})`, `${st.wait.cause} — ends in ${fmtDur(st.wait.endsInSecs)}`, 'dhcp-pool-wait']);
      }
      out.push(['Asked unanswered', String(st.askedUnanswered), 'dhcp-pool-unanswered']);
      out.push(['Renewed in wait', String(st.renewedInWait), 'dhcp-pool-renewed']);
      if (st.serversSeen?.length) out.push(['Other servers seen', st.serversSeen.map((s) => s.addr).join(', '), 'dhcp-pool-servers']);
      if (st.conflicts > 0) out.push(['Conflicts', String(st.conflicts), 'dhcp-pool-conflicts']);
    }
    const prevL = p.previous_lease_time_secs ? ` (prev ${p.previous_lease_time_secs} s)` : '';
    const prevM = p.previous_mclt_secs ? ` (prev ${p.previous_mclt_secs} s)` : '';
    out.push(['Lease time', `${p.lease_time_secs ?? 86400} s${prevL}`], ['MCLT', `${p.mclt_secs ?? 900} s${prevM}`]);
    if (p.router) out.push(['Router', p.router]);
    if (p.domain) out.push(['Domain', p.domain]);
    if (p.dns?.length) out.push(['DNS', p.dns.join(', ')]);
    if (p.exclusions?.length) out.push(['Exclusions', p.exclusions.join(', ')]);
    return out;
  }

  async function load() {
    try {
      const [p, r, st, obs, ls] = await Promise.all([
        api.dhcpPools(),
        api.dhcpReservations(),
        api.dhcpStatus().catch(() => null),
        api.dhcpObservations().catch(() => null),
        api.dhcpLeases().catch(() => ({ items: [] as Lease[] })),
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

  async function reserveLease(l: Lease) {
    if (!l.mac) return;
    busyMac = l.mac;
    leaseError = null;
    leaseNotice = '';
    try {
      await api.putDhcpReservation(l.mac, {
        mac: l.mac,
        ip: l.ip,
        hostname: priv === 0 && l.hostname ? l.hostname : undefined,
      });
      leaseNotice = `Reserved ${l.ip} for ${l.mac}.`;
      await load();
    } catch (e) {
      leaseError = e;
    } finally {
      busyMac = null;
    }
  }

  async function releaseLease(mac: string) {
    busyMac = mac;
    leaseError = null;
    leaseNotice = '';
    try {
      const r = await api.dhcpReleaseLease(mac);
      confirmRelease = null;
      leaseNotice = `Released ${r.addresses.join(', ')} for ${r.mac}. The next renewal will receive DHCPNAK.`;
      await load();
    } catch (e) {
      leaseError = e;
    } finally {
      busyMac = null;
    }
  }
</script>

{#snippet obsTbl(tid: string, rid: string, cols: string[], rows: { k: string; cells: [string, string?][] }[])}
  <div class="table-wrap">
    <table data-testid={tid}>
      <thead><tr>{#each cols as c (c)}<th>{c}</th>{/each}</tr></thead>
      <tbody>
        {#each rows as r (r.k)}
          <tr data-testid={rid}>
            {#each r.cells as [val, cls], i (i)}
              {#if cls?.startsWith('badge')}<td><span class={cls}>{val}</span></td>{:else}<td class={cls ?? ''}>{val}</td>{/if}
            {/each}
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/snippet}

<div class="page" data-testid="dhcp-page">
  <h1>DHCP<HelpButton id="dhcp" /></h1>
  <ErrorNote {error} />

  {#if status?.bindError}
    <p class="notice warn small" role="status" data-testid="dhcp-bind-error-banner">
      DHCP listener is off: {status.bindError}. DNS service is unaffected.
    </p>
  {/if}

  {#if waitingPools.length}
    <section class="notice warn dhcp-stack" role="status" data-testid="dhcp-wait-banner">
      <div class="row"><strong>DHCP safety wait active</strong><HelpButton id="dhcp-wait-banner" /></div>
      <ul class="dhcp-list small">
        {#each waitingPools as p (p.pool)}
          {@const w = p.wait!}
          <li data-testid="dhcp-wait-item">
            <span class="mono">{p.pool}</span> — <span class="badge warn">{w.kind}</span>
            <span>{w.cause}</span>, ends in <strong class="mono">{fmtDur(w.endsInSecs, 'ending now')}</strong>
            <span class="muted">({p.askedUnanswered} asked unanswered, {p.renewedInWait} renewed in wait)</span>
          </li>
        {/each}
      </ul>
    </section>
  {/if}

  <p class="notice small" role="status" data-testid="dhcp-stage1-note">
    Pools start in listen-only mode on every start-up so WrenDNS can observe the LAN before serving.
    {#if pools}
      <code>[dhcp] enabled</code> is {pools.enabled ? 'on' : 'off'}{pools.switchesSetByFile ? ' (set by file)' : ''}.
    {/if}
  </p>

  <div class="tabs" role="tablist" aria-label="DHCP sections">
    {#each [
      ['pools', `Pools (${pools?.items.length ?? 0})`],
      ['leases', `Leases (${priv >= 2 && !admin ? activeLeaseCount : ownLeases.length})`],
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
          <p class="muted small">Each pool defines one IPv4 subnet range and its options. Configuration files win.</p>
        </div>
        {#if admin}
          <button type="button" class="primary" data-testid="dhcp-add-pool" onclick={() => { editingPool = null; editorOpen = true; }}>
            Add pool
          </button>
        {/if}
      </div>

      <ErrorNote error={deleteError} />

      {#if !pools?.items.length}
        <p class="muted small">No DHCP pools configured yet.</p>
      {:else}
        <div class="pool-grid">
          {#each pools.items as entry (entry.pool.name)}
            {@const pname = entry.pool.name ?? ''}
            {@const st = statusByPool.get(pname) ?? null}
            <article class="card dhcp-stack" data-testid="dhcp-pool-card">
              <div class="card-head">
                <div>
                  <h3 class="mono">{pname}</h3>
                  <div class="muted small mono">{entry.pool.network}</div>
                </div>
                <div class="row">
                  <span class="badge {STATE_CLASS[st?.state ?? ''] ?? ''}" data-testid="dhcp-pool-state">
                    {STATE_LABEL[st?.state ?? ''] ?? 'off'}
                  </span>
                  <span class="badge" data-testid={entry.setByFile ? 'dhcp-pool-set-by-file' : undefined}>
                    {entry.setByFile ? 'set by file' : 'API'}
                  </span>
                </div>
              </div>
              {#if st?.heldBack}
                <p class="notice small" data-testid="dhcp-pool-held-back">
                  Serving held back: {HELD_BACK[st.heldBack] ?? st.heldBack}
                </p>
              {/if}
              {#if st?.unifiUnreadable}
                <p class="notice warn small" data-testid="dhcp-pool-unifi-unreadable">
                  A configured UniFi gateway could not be read; router DHCP overlap could not be verified.
                </p>
              {/if}
              <dl class="dhcp-meta small">
                {#each poolRows(entry, st) as [k, v, tid] (k)}
                  <div><dt>{k}</dt><dd class="mono" data-testid={tid}>{v}</dd></div>
                {/each}
              </dl>
              {#if admin}
                <div class="row">
                  {#if entry.setByFile}
                    <span class="muted small">Defined in configuration files (read-only here).</span>
                  {:else if confirmDelete === pname}
                    <button type="button" class="danger" disabled={busy} onclick={() => void removePool(pname)}>Confirm delete</button>
                    <button type="button" disabled={busy} onclick={() => (confirmDelete = null)}>Cancel</button>
                  {:else}
                    <button type="button" onclick={() => { editingPool = entry; editorOpen = true; }}>Edit</button>
                    <button type="button" onclick={() => (confirmDelete = pname)}>Delete</button>
                  {/if}
                </div>
              {/if}
            </article>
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
              disabled={!enabled || !pools?.items.length}
              onDone={load}
            />
          </article>

          <article class="card dhcp-stack" data-testid="dhcp-check-now">
            <div class="card-head">
              <div>
                <h3>Check for another DHCP server<HelpButton id="dhcp-check-now" /></h3>
                <p class="muted small">Sends one DHCPDISCOVER from port 68 with this node's probe MAC.</p>
              </div>
              <button type="button" disabled={!enabled || checkBusy} data-testid="dhcp-check-now-btn" onclick={runCheck}>
                {checkBusy ? 'Checking…' : 'Check now'}
              </button>
            </div>
            <ErrorNote error={checkError} />
            {#if checkResult}
              <p class="notice {checkResult.servers.length ? 'warn' : 'ok'} small" role="status" data-testid="dhcp-check-now-result">
                {#if checkResult.servers.length}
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
                <p class="muted small">Start the long safety wait (Wl) after restoring a backup.</p>
              </div>
              <GuardedChange id="dhcp-store-restored" label="Lease store restored" startLabel="Mark lease store restored" disabled={!enabled} onDone={load} />
            </div>
            {#if waitingWl.length}
              <div class="dhcp-stack" data-testid="dhcp-action-wait-end">
                <div>
                  <h4>End long wait (Wl) early<HelpButton id="dhcp-wait-end" /></h4>
                  <p class="muted small">
                    Pools: <span class="mono">{waitingWl.map((p) => p.pool).join(', ')}</span>.
                    Renewed: <strong class="mono" data-testid="dhcp-wait-renewed-total">{renewedWlTotal}</strong>.
                  </p>
                  <p class="muted small" data-testid="dhcp-wait-seen-addresses">
                    Addresses seen during wait: {#if seenAddresses.length}<span class="mono">{seenAddresses.join(', ')}</span>{:else}none{/if}
                  </p>
                </div>
                <GuardedChange id="dhcp-wait-end" label="End long wait (Wl) early" startLabel="End long wait early" disabled={!enabled} onDone={load} />
              </div>
            {/if}
          </article>
        </div>
      {/if}
    </section>
  {:else if tab === 'leases'}
    <section class="dhcp-stack" data-testid="dhcp-leases-tab">
      <div class="dhcp-bar">
        <div>
          <h2>Leases<HelpButton id="dhcp-leases" /></h2>
          <p class="muted small">
            Addresses held in WrenDNS's own DHCP lease store.
            {#if priv === 1}Host names are hashed at privacy level 1.{:else if priv >= 2}Host names are omitted at privacy level {priv}.{/if}
          </p>
        </div>
      </div>
      <ErrorNote error={leaseError} />
      {#if leaseNotice}<p class="notice ok small" role="status" data-testid="dhcp-lease-action-msg">{leaseNotice}</p>{/if}
      {#if priv >= 2 && !admin}
        <p class="notice small" data-testid="dhcp-leases-counts-only">
          Privacy level {priv} hides per-lease rows from non-administrators. Active leases: <strong class="mono">{activeLeaseCount}</strong>.
        </p>
      {:else if !ownLeases.length}
        <p class="muted small" data-testid="dhcp-leases-empty">No DHCP leases recorded yet.</p>
      {:else}
        <div class="table-wrap">
          <table data-testid="dhcp-leases-table">
            <thead>
              <tr>
                <th>MAC</th><th>Address</th>{#if priv < 2}<th>Name</th>{/if}<th>Client</th><th>Node</th><th>State</th><th>Ends</th><th>Reserved</th>{#if admin}<th>Actions</th>{/if}
              </tr>
            </thead>
            <tbody>
              {#each ownLeases as l (l.ip + ':' + l.mac)}
                {@const lbusy = busyMac === l.mac}
                <tr data-testid="dhcp-lease-row">
                  <td class="mono">{l.mac || '–'}</td>
                  <td class="mono">{l.ip}</td>
                  {#if priv < 2}<td class="mono" data-testid="dhcp-lease-hostname">{l.hostname ?? '–'}</td>{/if}
                  <td>{l.clientName ?? '–'}</td>
                  <td class="mono">{l.node ?? '–'}</td>
                  <td><span class="badge" data-testid="dhcp-lease-state">{l.state ?? 'active'}</span></td>
                  <td class="mono small">{fmtEnd(l.expiresUnixSeconds)}</td>
                  <td>{#if l.reserved}<span class="badge info" data-testid="dhcp-lease-reserved">reserved</span>{:else}<span class="muted">–</span>{/if}</td>
                  {#if admin}
                    <td>
                      {#if l.mac}
                        <div class="row">
                          {#if !l.reserved}
                            <button type="button" disabled={lbusy} data-testid="dhcp-lease-reserve" onclick={() => void reserveLease(l)}>Reserve</button>
                          {/if}
                          {#if l.state !== 'reset' && l.state !== 'abandoned'}
                            {#if confirmRelease === l.mac}
                              <button type="button" class="danger" disabled={lbusy} data-testid="dhcp-lease-release-confirm" onclick={() => void releaseLease(l.mac)}>Confirm release</button>
                              <button type="button" disabled={lbusy} onclick={() => (confirmRelease = null)}>Cancel</button>
                            {:else}
                              <button type="button" disabled={lbusy} data-testid="dhcp-lease-release" onclick={() => (confirmRelease = l.mac)}>Release</button>
                            {/if}
                          {/if}
                        </div>
                      {:else}
                        <span class="muted">–</span>
                      {/if}
                    </td>
                  {/if}
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>
  {:else if tab === 'reservations'}
    <DhcpReservations items={reservations?.items ?? []} {admin} hasPools={!!pools?.items.length} onchanged={load} />
  {:else}
    {@const serversSeen = observations?.serversSeen ?? []}
    {@const routerOverlaps = observations?.routerOverlaps ?? []}
    {@const conflicts = observations?.conflicts ?? []}
    {@const claims = observations?.claims ?? []}
    {@const wouldHaveDone = observations?.wouldHaveDone ?? []}
    <section class="dhcp-stack" data-testid="dhcp-conflicts-tab">
      <div class="dhcp-bar">
        <div>
          <h2>Conflicts and other servers<HelpButton id="dhcp-conflicts" /></h2>
          <p class="muted small">Passive port 67 observations: other DHCP servers, router overlaps, conflicts, and listen-only activity.</p>
        </div>
      </div>
      {#if !observations}
        <p class="muted small">No observations loaded yet.</p>
      {:else}
        {#if observations.bindError}<p class="notice warn small" data-testid="dhcp-bind-error">Port 67 could not be bound: {observations.bindError}</p>{/if}
        {#if observations.rowsHidden}
          <p class="notice small" data-testid="dhcp-obs-rows-hidden">
            Privacy level {observations.privacyLevel} hides per-device rows from non-administrators.
            Summary: {observations.serversCount} other servers, {observations.conflictsCount} conflicts, {observations.claimsCount} claims.
          </p>
        {/if}
        <div class="card dhcp-stack">
          <h3>Other DHCP servers seen ({observations.serversCount})</h3>
          {#if !serversSeen.length}<p class="muted small">No other DHCP server has been observed.</p>
          {:else}
            {@render obsTbl('dhcp-servers-table', 'dhcp-server-row', ['Pool', 'Server IP', 'Observations', 'Last seen'],
              serversSeen.map((s) => ({ k: `${s.pool}:${s.addr}`, cells: [[s.pool, 'mono'], [s.addr, 'mono'], [String(s.count), 'mono'], [ago(s.lastSeenSecsAgo), 'small muted']] })))}
          {/if}
        </div>
        {#if routerOverlaps.length}
          <div class="card dhcp-stack">
            <h3>Router DHCP overlaps ({routerOverlaps.length})</h3>
            {@render obsTbl('dhcp-overlaps-table', 'dhcp-overlap-row', ['Pool', 'Router', 'Network', 'Router DHCP range'],
              routerOverlaps.map((o) => ({ k: `${o.pool}:${o.router}:${o.network}`, cells: [[o.pool, 'mono'], [o.router], [o.network], [`${o.rangeStart} – ${o.rangeEnd}`, 'mono']] })))}
          </div>
        {/if}
        {#if !observations.rowsHidden}
          <div class="card dhcp-stack">
            <h3>Address conflicts ({observations.conflictsCount})</h3>
            {#if !conflicts.length}<p class="muted small">No address conflicts observed.</p>
            {:else}
              {@render obsTbl('dhcp-conflicts-table', 'dhcp-conflict-row', ['Pool', 'Address', 'Source', 'MAC', 'Last seen'],
                conflicts.map((c) => ({ k: `${c.pool}:${c.ip}:${c.source}`, cells: [[c.pool, 'mono'], [c.ip, 'mono'], [c.source, 'badge warn'], [c.mac ?? '–', 'mono'], [ago(c.lastSeenSecsAgo), 'small muted']] })))}
            {/if}
          </div>
          <div class="card dhcp-stack">
            <h3>Client claims and listen-only activity ({observations.claimsCount})</h3>
            {#if !claims.length && !wouldHaveDone.length}
              <p class="muted small">No listen-only claims or requests recorded yet.</p>
            {:else}
              {#if claims.length}
                {@render obsTbl('dhcp-claims-table', 'dhcp-claim-row', ['Pool', 'Address', 'Client', 'Kind', 'Last seen'],
                  claims.map((cl) => ({ k: `${cl.pool}:${cl.ip}:${cl.client}`, cells: [[cl.pool, 'mono'], [cl.ip, 'mono'], [cl.client, 'mono'], [cl.kind, 'badge'], [ago(cl.lastSeenSecsAgo), 'small muted']] })))}
              {/if}
              {#if wouldHaveDone.length}
                <h4>What WrenDNS would have done</h4>
                {@render obsTbl('dhcp-would-have-table', 'dhcp-would-have-row', ['Pool', 'Client', 'Address', 'Action', 'Reason', 'When'],
                  wouldHaveDone.map((w, idx) => ({ k: String(idx), cells: [[w.pool, 'mono'], [w.client, 'mono'], [w.ip ?? '–', 'mono'], [w.action, 'mono'], [w.reason, 'small'], [ago(w.secsAgo), 'small muted']] })))}
              {/if}
            {/if}
          </div>
        {/if}
      {/if}
    </section>
  {/if}
</div>

{#if editorOpen}
  <DhcpPoolEditor entry={editingPool} onclose={() => { editorOpen = false; editingPool = null; }} onsaved={load} />
{/if}

<style>
  .tabs { display: flex; gap: var(--space-2); border-bottom: 1px solid var(--border); padding-bottom: var(--space-2); flex-wrap: wrap; }
  .tabs button.active { background: var(--surface); border-color: var(--border-strong); font-weight: 600; }
  .pool-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(320px, 1fr)); gap: var(--space-3); }
  .page :global(.dhcp-stack) { display: grid; gap: var(--space-3); align-content: start; }
  .page :global(.dhcp-bar) { display: flex; align-items: flex-start; justify-content: space-between; gap: var(--space-3); flex-wrap: wrap; }
  .page :global(.dhcp-stack h3), .page :global(.dhcp-stack h4), .page :global(.dhcp-bar h2) { margin: 0; }
  .page :global(.dhcp-bar p) { margin: var(--space-1) 0 0; }
  .page :global(.dhcp-list) { margin: 0; padding-left: var(--space-4); display: grid; gap: var(--space-1); }
  .page :global(.dhcp-meta) { display: grid; gap: var(--space-1); margin: 0; }
  .page :global(.dhcp-meta > div) { display: flex; justify-content: space-between; gap: var(--space-2); }
  .page :global(.dhcp-meta dt) { color: var(--ink-muted); }
  .page :global(.dhcp-meta dd) { margin: 0; text-align: right; }
  :global(.dhcp-grid2) { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: var(--space-3); }
  :global(.dhcp-grid3) { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: var(--space-3); }
  :global(.dhcp-field) { display: grid; gap: var(--space-1); font-size: var(--type-body-sm-size); }
  :global(.dhcp-field input), :global(.dhcp-field textarea), :global(.dhcp-field select) { width: 100%; }
  :global(.dhcp-actions) { display: flex; gap: var(--space-2); justify-content: flex-end; padding-top: var(--space-2); border-top: 1px solid var(--border); }
</style>
