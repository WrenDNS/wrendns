<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: CLU-903, API-901 (T51.7 AC5; docs/design/dhcp.md §1.1 & §10) — shared section 1.1
  // service-impact panel rendered on both Cluster and DHCP pages.
  import type { S } from '../api';
  import { duration } from '../format';
  import HelpButton from './HelpButton.svelte';

  let {
    impact,
    testId = 'dhcp-service-impact',
    showPreviews = false,
  }: {
    impact: S['DhcpServiceImpactView'];
    testId?: string;
    showPreviews?: boolean;
  } = $props();
</script>

<div class="impact-panel" data-testid={testId}>
  <div class="row impact-head">
    <h3>DHCP service impact<HelpButton id="dhcp-service-impact" /></h3>
    <span class="badge" data-testid={`${testId}-mode`}>{impact.modeLabel}</span>
    <span class="muted small mono" data-testid={`${testId}-waits`}>W {duration(impact.wSecs)} · Wl {duration(impact.wlSecs)}</span>
  </div>
  <p class="notice small" role="status" data-testid={`${testId}-current`}>{impact.currentSummary}</p>
  {#if impact.rows?.length}
    <table class="compact small" data-testid={`${testId}-table`}>
      <thead>
        <tr><th>Event</th><th>What devices see</th></tr>
      </thead>
      <tbody>
        {#each impact.rows ?? [] as r (r.event)}
          <tr class:active-row={r.active} data-active={r.active ? 'true' : undefined}>
            <td>{r.event}{#if r.active}{' '}<span class="badge warn">now</span>{/if}</td>
            <td>{r.impact}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
  {#if showPreviews}
    <details class="small impact-previews" data-testid="dhcp-action-previews">
      <summary>Cluster change previews (failover mode, witness)</summary>
      <dl class="facts small">
        <dt>Failover mode</dt><dd data-testid="dhcp-preview-failover-mode">{impact.previews.failoverMode}</dd>
        <dt>Witness join</dt><dd data-testid="dhcp-preview-witness-join">{impact.previews.witnessJoin}</dd>
      </dl>
    </details>
  {/if}
</div>

<style>
  .impact-panel {
    margin-top: 12px;
  }
  .impact-head {
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 6px;
  }
  .impact-head h3 {
    margin: 0;
  }
  .active-row td {
    font-weight: 600;
  }
  .impact-previews {
    margin-top: 8px;
  }
</style>
