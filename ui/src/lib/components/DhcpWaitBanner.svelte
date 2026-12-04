<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: CLU-903, OPS-905 (T51.3 stage 2, ADR-1132) — wait banner shown whenever any pool has a
  // running safety wait (W or Wl), reporting its kind, reason, remaining time, and the two wait
  // counts (devices asked and unanswered, clients renewed during the wait).
  import type { S } from '../api';
  import HelpButton from './HelpButton.svelte';

  type PoolStatus = S['DhcpPoolStatusInfo'];

  let { pools }: { pools: PoolStatus[] } = $props();

  const waiting = $derived(pools.filter((p) => p.wait != null));

  function formatDuration(secs: number): string {
    if (secs <= 0) return 'ending now';
    const h = Math.floor(secs / 3600);
    const m = Math.floor((secs % 3600) / 60);
    const s = secs % 60;
    if (h > 0) return `${h}h ${m}m`;
    if (m > 0) return `${m}m ${s}s`;
    return `${s}s`;
  }
</script>

{#if waiting.length > 0}
  <section class="notice warn wait-banner" role="status" data-testid="dhcp-wait-banner">
    <div class="banner-head">
      <strong>DHCP safety wait active</strong>
      <HelpButton id="dhcp-wait-banner" />
    </div>
    <ul class="wait-list small">
      {#each waiting as p (p.pool)}
        {@const w = p.wait!}
        <li data-testid="dhcp-wait-item">
          <span class="mono">{p.pool}</span>
          — <span class="badge warn">{w.kind}</span>
          <span>{w.cause}</span>,
          <span>ends in <strong class="mono">{formatDuration(w.endsInSecs)}</strong></span>
          <span class="muted">
            ({p.askedUnanswered} asked unanswered, {p.renewedInWait} renewed in wait)
          </span>
        </li>
      {/each}
    </ul>
  </section>
{/if}

<style>
  .wait-banner {
    display: grid;
    gap: var(--space-2);
  }
  .banner-head {
    display: flex;
    align-items: center;
    gap: var(--space-1);
  }
  .wait-list {
    margin: 0;
    padding-left: var(--space-4);
    display: grid;
    gap: var(--space-1);
  }
</style>
