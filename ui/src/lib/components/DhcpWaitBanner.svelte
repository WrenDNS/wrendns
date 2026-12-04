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

  const fmt = (s: number) =>
    s <= 0 ? 'ending now' : s >= 3600 ? `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m` : s >= 60 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${s}s`;
</script>

{#if waiting.length > 0}
  <section class="notice warn dhcp-stack" role="status" data-testid="dhcp-wait-banner">
    <div class="row">
      <strong>DHCP safety wait active</strong>
      <HelpButton id="dhcp-wait-banner" />
    </div>
    <ul class="dhcp-list small">
      {#each waiting as p (p.pool)}
        {@const w = p.wait!}
        <li data-testid="dhcp-wait-item">
          <span class="mono">{p.pool}</span> — <span class="badge warn">{w.kind}</span>
          <span>{w.cause}</span>, ends in <strong class="mono">{fmt(w.endsInSecs)}</strong>
          <span class="muted">({p.askedUnanswered} asked unanswered, {p.renewedInWait} renewed in wait)</span>
        </li>
      {/each}
    </ul>
  </section>
{/if}
