<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: CLU-903, API-902 (T51.3 stage 3, ADR-1132, ADR-956) — guarded typed actions for DHCP:
  // "Lease store restored" (`dhcp-store-restored`, starts Wl) and "End long wait (Wl) early"
  // (`dhcp-wait-end`, shows seen and renewed addresses during the wait).
  import type { S } from '../api';
  import GuardedChange from './GuardedChange.svelte';
  import HelpButton from './HelpButton.svelte';

  let {
    status = null,
    observations = null,
    enabled = false,
    onchanged = undefined,
  }: {
    status?: S['DhcpStatusResponse'] | null;
    observations?: S['DhcpObservationsResponse'] | null;
    enabled?: boolean;
    onchanged?: () => void;
  } = $props();

  const waitingWl = $derived((status?.pools ?? []).filter((p) => p.wait?.kind === 'Wl'));
  const renewedTotal = $derived(
    waitingWl.reduce((sum, p) => sum + p.renewedInWait, 0),
  );
  const seenAddresses = $derived.by(() => {
    const set = new Set<string>();
    for (const c of observations?.claims ?? []) set.add(c.ip);
    for (const c of observations?.conflicts ?? []) set.add(c.ip);
    return [...set].sort();
  });
</script>

<article class="card dhcp-stack" data-testid="dhcp-typed-actions">
  <h3>Safety wait actions</h3>

  <div class="dhcp-stack" data-testid="dhcp-action-restored">
    <div>
      <h4>Lease store restored<HelpButton id="dhcp-store-restored" /></h4>
      <p class="muted small">
        Start the long safety wait (Wl) after restoring a disk image or backup so no new address is
        handed out while existing leases remain active.
      </p>
    </div>
    <GuardedChange
      id="dhcp-store-restored"
      label="Lease store restored"
      startLabel="Mark lease store restored"
      disabled={!enabled}
      onDone={onchanged}
    />
  </div>

  {#if waitingWl.length > 0}
    <div class="dhcp-stack" data-testid="dhcp-action-wait-end">
      <div>
        <h4>End long wait (Wl) early<HelpButton id="dhcp-wait-end" /></h4>
        <p class="muted small">
          Pools waiting: <span class="mono">{waitingWl.map((p) => p.pool).join(', ')}</span>.
          Clients renewed during wait: <strong class="mono" data-testid="dhcp-wait-renewed-total">{renewedTotal}</strong>.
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
        onDone={onchanged}
      />
    </div>
  {/if}
</article>
