<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: OPS-905, ADR-102 (T51.3 stage 2, ADR-1132) — Conflicts and other servers tab: shows
  // foreign DHCP servers passively detected, router networks with DHCP enabled overlapping a pool,
  // neighbour-table / DNS-client / DECLINE conflicts, listen-only REBINDING and INIT-REBOOT claims,
  // and what WrenDNS would have done while listening only.
  import type { S } from '../api';
  import HelpButton from './HelpButton.svelte';

  type Obs = S['DhcpObservationsResponse'];

  let { observations }: { observations: Obs | null } = $props();

  const serversSeen = $derived(observations?.serversSeen ?? []);
  const routerOverlaps = $derived(observations?.routerOverlaps ?? []);
  const conflicts = $derived(observations?.conflicts ?? []);
  const claims = $derived(observations?.claims ?? []);
  const wouldHaveDone = $derived(observations?.wouldHaveDone ?? []);

  function formatAgo(secs: number): string {
    if (secs < 60) return `${secs}s ago`;
    const m = Math.floor(secs / 60);
    if (m < 60) return `${m}m ago`;
    return `${Math.floor(m / 60)}h ${m % 60}m ago`;
  }
</script>

<section class="conflicts-section" data-testid="dhcp-conflicts-tab">
  <div class="bar">
    <div>
      <h2>Conflicts and other servers<HelpButton id="dhcp-conflicts" /></h2>
      <p class="muted small">
        Passive observations gathered while listening on port 67: other DHCP servers, overlapping
        router DHCP ranges, address conflicts, and listen-only activity.
      </p>
    </div>
  </div>

  {#if !observations}
    <p class="muted small">No observations loaded yet.</p>
  {:else}
    {#if observations.bindError}
      <p class="notice warn small" data-testid="dhcp-bind-error">
        Port 67 could not be bound: {observations.bindError}
      </p>
    {/if}

    {#if observations.rowsHidden}
      <p class="notice small" data-testid="dhcp-obs-rows-hidden">
        Privacy level {observations.privacyLevel} hides per-device rows from non-administrators.
        Summary counts: {observations.serversCount} other servers, {observations.conflictsCount} conflicts,
        {observations.claimsCount} client claims.
      </p>
    {/if}

    <div class="card sub-card">
      <h3>Other DHCP servers seen ({observations.serversCount})</h3>
      {#if serversSeen.length === 0}
        <p class="muted small">No other DHCP server has been observed.</p>
      {:else}
        <div class="table-wrap">
          <table data-testid="dhcp-servers-table">
            <thead>
              <tr>
                <th>Pool</th>
                <th>Server IP</th>
                <th>Observations</th>
                <th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {#each serversSeen as s (s.pool + ':' + s.addr)}
                <tr data-testid="dhcp-server-row">
                  <td class="mono">{s.pool}</td>
                  <td class="mono">{s.addr}</td>
                  <td class="mono">{s.count}</td>
                  <td class="small muted">{formatAgo(s.lastSeenSecsAgo)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>

    {#if routerOverlaps.length > 0}
      <div class="card sub-card">
        <h3>Router DHCP overlaps ({routerOverlaps.length})</h3>
        <div class="table-wrap">
          <table data-testid="dhcp-overlaps-table">
            <thead>
              <tr>
                <th>Pool</th>
                <th>Router</th>
                <th>Network</th>
                <th>Router DHCP range</th>
              </tr>
            </thead>
            <tbody>
              {#each routerOverlaps as o (o.pool + ':' + o.router + ':' + o.network)}
                <tr data-testid="dhcp-overlap-row">
                  <td class="mono">{o.pool}</td>
                  <td>{o.router}</td>
                  <td>{o.network}</td>
                  <td class="mono">{o.rangeStart} – {o.rangeEnd}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </div>
    {/if}

    {#if !observations.rowsHidden}
      <div class="card sub-card">
        <h3>Address conflicts ({observations.conflictsCount})</h3>
        {#if conflicts.length === 0}
          <p class="muted small">No address conflicts observed.</p>
        {:else}
          <div class="table-wrap">
            <table data-testid="dhcp-conflicts-table">
              <thead>
                <tr>
                  <th>Pool</th>
                  <th>Address</th>
                  <th>Source</th>
                  <th>MAC</th>
                  <th>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {#each conflicts as c (c.pool + ':' + c.ip + ':' + c.source)}
                  <tr data-testid="dhcp-conflict-row">
                    <td class="mono">{c.pool}</td>
                    <td class="mono">{c.ip}</td>
                    <td><span class="badge warn">{c.source}</span></td>
                    <td class="mono">{c.mac ?? '–'}</td>
                    <td class="small muted">{formatAgo(c.lastSeenSecsAgo)}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </div>

      <div class="card sub-card">
        <h3>Client claims and listen-only activity ({observations.claimsCount})</h3>
        {#if claims.length === 0 && wouldHaveDone.length === 0}
          <p class="muted small">No listen-only claims or requests recorded yet.</p>
        {:else}
          {#if claims.length > 0}
            <div class="table-wrap">
              <table data-testid="dhcp-claims-table">
                <thead>
                  <tr>
                    <th>Pool</th>
                    <th>Address</th>
                    <th>Client</th>
                    <th>Kind</th>
                    <th>Last seen</th>
                  </tr>
                </thead>
                <tbody>
                  {#each claims as cl (cl.pool + ':' + cl.ip + ':' + cl.client)}
                    <tr data-testid="dhcp-claim-row">
                      <td class="mono">{cl.pool}</td>
                      <td class="mono">{cl.ip}</td>
                      <td class="mono">{cl.client}</td>
                      <td><span class="badge">{cl.kind}</span></td>
                      <td class="small muted">{formatAgo(cl.lastSeenSecsAgo)}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/if}

          {#if wouldHaveDone.length > 0}
            <h4>What WrenDNS would have done</h4>
            <div class="table-wrap">
              <table data-testid="dhcp-would-have-table">
                <thead>
                  <tr>
                    <th>Pool</th>
                    <th>Client</th>
                    <th>Address</th>
                    <th>Action</th>
                    <th>Reason</th>
                    <th>When</th>
                  </tr>
                </thead>
                <tbody>
                  {#each wouldHaveDone as w, idx (idx)}
                    <tr data-testid="dhcp-would-have-row">
                      <td class="mono">{w.pool}</td>
                      <td class="mono">{w.client}</td>
                      <td class="mono">{w.ip ?? '–'}</td>
                      <td class="mono">{w.action}</td>
                      <td class="small">{w.reason}</td>
                      <td class="small muted">{formatAgo(w.secsAgo)}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/if}
        {/if}
      </div>
    {/if}
  {/if}
</section>

<style>
  .conflicts-section {
    display: grid;
    gap: var(--space-3);
  }
  .bar h2 {
    margin: 0;
  }
  .bar p {
    margin: var(--space-1) 0 0;
  }
  .sub-card {
    display: grid;
    gap: var(--space-2);
  }
  .sub-card h3,
  .sub-card h4 {
    margin: 0;
  }
</style>
