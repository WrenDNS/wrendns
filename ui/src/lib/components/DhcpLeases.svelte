<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: OPS-008, ADR-102 (T51.3 stage 2, ADR-1132) — Leases tab on the DHCP page (read-only in
  // stage 2; Reserve and Release controls join in stage 3). Shows MAC, address, host name (hashed
  // at privacy level 1, omitted at level 2+), client, node, state, ends, and reserved badge. At
  // privacy level 2+ for non-admins, displays counts only.
  import type { S } from '../api';
  import HelpButton from './HelpButton.svelte';

  type Lease = S['DhcpLease'];

  let {
    leases,
    privacyLevel = 0,
    admin = false,
    activeCount = 0,
  }: {
    leases: Lease[];
    privacyLevel?: number;
    admin?: boolean;
    activeCount?: number;
  } = $props();

  const ownLeases = $derived(leases.filter((l) => l.source === 'dhcp'));
  const countsOnly = $derived(privacyLevel >= 2 && !admin);

  function formatEnd(unix: number): string {
    if (!unix) return '–';
    const d = new Date(unix * 1000);
    return Number.isNaN(d.getTime()) ? '–' : d.toLocaleString();
  }
</script>

<section class="leases-section" data-testid="dhcp-leases-tab">
  <div class="bar">
    <div>
      <h2>Leases<HelpButton id="dhcp-leases" /></h2>
      <p class="muted small">
        Addresses held in WrenDNS's own DHCP lease store.
        {#if privacyLevel === 1}
          Host names are hashed with the cluster privacy key at privacy level 1.
        {:else if privacyLevel >= 2}
          Host names are not stored or shown at privacy level {privacyLevel}.
        {/if}
      </p>
    </div>
  </div>

  {#if countsOnly}
    <p class="notice small" data-testid="dhcp-leases-counts-only">
      Privacy level {privacyLevel} hides per-lease rows from non-administrators. Active leases across
      configured pools: <strong class="mono">{activeCount}</strong>.
    </p>
  {:else if ownLeases.length === 0}
    <p class="muted small" data-testid="dhcp-leases-empty">No DHCP leases recorded yet.</p>
  {:else}
    <div class="table-wrap">
      <table data-testid="dhcp-leases-table">
        <thead>
          <tr>
            <th>MAC</th>
            <th>Address</th>
            {#if privacyLevel < 2}
              <th>Name</th>
            {/if}
            <th>Client</th>
            <th>Node</th>
            <th>State</th>
            <th>Ends</th>
            <th>Reserved</th>
          </tr>
        </thead>
        <tbody>
          {#each ownLeases as l (l.ip + ':' + l.mac)}
            <tr data-testid="dhcp-lease-row">
              <td class="mono">{l.mac || '–'}</td>
              <td class="mono">{l.ip}</td>
              {#if privacyLevel < 2}
                <td class="mono" data-testid="dhcp-lease-hostname">{l.hostname ?? '–'}</td>
              {/if}
              <td>{l.clientName ?? '–'}</td>
              <td class="mono">{l.node ?? '–'}</td>
              <td>
                <span class="badge" data-testid="dhcp-lease-state">{l.state ?? 'active'}</span>
              </td>
              <td class="mono small">{formatEnd(l.expiresUnixSeconds)}</td>
              <td>
                {#if l.reserved}
                  <span class="badge info" data-testid="dhcp-lease-reserved">reserved</span>
                {:else}
                  <span class="muted">–</span>
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</section>

<style>
  .leases-section {
    display: grid;
    gap: var(--space-3);
  }
  .bar h2 {
    margin: 0;
  }
  .bar p {
    margin: var(--space-1) 0 0;
  }
</style>
