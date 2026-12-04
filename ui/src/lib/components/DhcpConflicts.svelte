<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: OPS-905, ADR-102 (T51.3 stage 2, ADR-1132) — Conflicts and other servers tab: shows
  // foreign DHCP servers passively detected, router networks with DHCP enabled overlapping a pool,
  // neighbour-table / DNS-client / DECLINE conflicts, listen-only REBINDING and INIT-REBOOT claims,
  // and what WrenDNS would have done while listening only.
  import type { S } from '../api';
  import HelpButton from './HelpButton.svelte';

  let { observations }: { observations: S['DhcpObservationsResponse'] | null } = $props();

  const serversSeen = $derived(observations?.serversSeen ?? []);
  const routerOverlaps = $derived(observations?.routerOverlaps ?? []);
  const conflicts = $derived(observations?.conflicts ?? []);
  const claims = $derived(observations?.claims ?? []);
  const wouldHaveDone = $derived(observations?.wouldHaveDone ?? []);

  const ago = (s: number) =>
    s < 60
      ? `${s}s ago`
      : s < 3600
        ? `${Math.floor(s / 60)}m ago`
        : `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m ago`;
</script>

{#snippet tbl(tid: string, rid: string, cols: string[], rows: { k: string; cells: [string, string?][] }[])}
  <div class="table-wrap">
    <table data-testid={tid}>
      <thead><tr>{#each cols as c (c)}<th>{c}</th>{/each}</tr></thead>
      <tbody>
        {#each rows as r (r.k)}
          <tr data-testid={rid}>
            {#each r.cells as [val, cls], i (i)}
              {#if cls?.startsWith('badge')}
                <td><span class={cls}>{val}</span></td>
              {:else}
                <td class={cls ?? ''}>{val}</td>
              {/if}
            {/each}
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/snippet}

<section class="dhcp-stack" data-testid="dhcp-conflicts-tab">
  <div class="dhcp-bar">
    <div>
      <h2>Conflicts and other servers<HelpButton id="dhcp-conflicts" /></h2>
      <p class="muted small">
        Passive port 67 observations: other DHCP servers, overlapping router ranges, address conflicts, and listen-only activity.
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

    <div class="card dhcp-stack">
      <h3>Other DHCP servers seen ({observations.serversCount})</h3>
      {#if !serversSeen.length}
        <p class="muted small">No other DHCP server has been observed.</p>
      {:else}
        {@render tbl(
          'dhcp-servers-table',
          'dhcp-server-row',
          ['Pool', 'Server IP', 'Observations', 'Last seen'],
          serversSeen.map((s) => ({
            k: `${s.pool}:${s.addr}`,
            cells: [[s.pool, 'mono'], [s.addr, 'mono'], [String(s.count), 'mono'], [ago(s.lastSeenSecsAgo), 'small muted']],
          })),
        )}
      {/if}
    </div>

    {#if routerOverlaps.length}
      <div class="card dhcp-stack">
        <h3>Router DHCP overlaps ({routerOverlaps.length})</h3>
        {@render tbl(
          'dhcp-overlaps-table',
          'dhcp-overlap-row',
          ['Pool', 'Router', 'Network', 'Router DHCP range'],
          routerOverlaps.map((o) => ({
            k: `${o.pool}:${o.router}:${o.network}`,
            cells: [[o.pool, 'mono'], [o.router], [o.network], [`${o.rangeStart} – ${o.rangeEnd}`, 'mono']],
          })),
        )}
      </div>
    {/if}

    {#if !observations.rowsHidden}
      <div class="card dhcp-stack">
        <h3>Address conflicts ({observations.conflictsCount})</h3>
        {#if !conflicts.length}
          <p class="muted small">No address conflicts observed.</p>
        {:else}
          {@render tbl(
            'dhcp-conflicts-table',
            'dhcp-conflict-row',
            ['Pool', 'Address', 'Source', 'MAC', 'Last seen'],
            conflicts.map((c) => ({
              k: `${c.pool}:${c.ip}:${c.source}`,
              cells: [[c.pool, 'mono'], [c.ip, 'mono'], [c.source, 'badge warn'], [c.mac ?? '–', 'mono'], [ago(c.lastSeenSecsAgo), 'small muted']],
            })),
          )}
        {/if}
      </div>

      <div class="card dhcp-stack">
        <h3>Client claims and listen-only activity ({observations.claimsCount})</h3>
        {#if !claims.length && !wouldHaveDone.length}
          <p class="muted small">No listen-only claims or requests recorded yet.</p>
        {:else}
          {#if claims.length}
            {@render tbl(
              'dhcp-claims-table',
              'dhcp-claim-row',
              ['Pool', 'Address', 'Client', 'Kind', 'Last seen'],
              claims.map((cl) => ({
                k: `${cl.pool}:${cl.ip}:${cl.client}`,
                cells: [[cl.pool, 'mono'], [cl.ip, 'mono'], [cl.client, 'mono'], [cl.kind, 'badge'], [ago(cl.lastSeenSecsAgo), 'small muted']],
              })),
            )}
          {/if}
          {#if wouldHaveDone.length}
            <h4>What WrenDNS would have done</h4>
            {@render tbl(
              'dhcp-would-have-table',
              'dhcp-would-have-row',
              ['Pool', 'Client', 'Address', 'Action', 'Reason', 'When'],
              wouldHaveDone.map((w, idx) => ({
                k: String(idx),
                cells: [[w.pool, 'mono'], [w.client, 'mono'], [w.ip ?? '–', 'mono'], [w.action, 'mono'], [w.reason, 'small'], [ago(w.secsAgo), 'small muted']],
              })),
            )}
          {/if}
        {/if}
      </div>
    {/if}
  {/if}
</section>
