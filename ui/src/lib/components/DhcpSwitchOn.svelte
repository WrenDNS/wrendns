<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: OPS-905, API-902 (T51.3 stage 3, ADR-1132, ADR-956) — guarded switch-on and switch-off
  // control for DHCPv4 serving (`dhcp-serve`). Uses `GuardedChange` so preview refusals (naming
  // overlapping UniFi networks, foreign servers, or listen-only minimum), warnings, and typed
  // confirmation go through the server's guarded engine.
  import type { S } from '../api';
  import GuardedChange from './GuardedChange.svelte';
  import HelpButton from './HelpButton.svelte';

  let {
    status = null,
    enabled = false,
    hasPools = false,
    onchanged = undefined,
  }: {
    status?: S['DhcpStatusResponse'] | null;
    enabled?: boolean;
    hasPools?: boolean;
    onchanged?: () => void;
  } = $props();

  const pools = $derived(status?.pools ?? []);
  const anyServing = $derived(pools.some((p) => p.state === 'serving'));
  const targetServe = $derived(!anyServing);
</script>

<article class="card dhcp-stack" data-testid="dhcp-switch-on">
  <div class="card-head">
    <div>
      <h3>DHCP serving<HelpButton id="dhcp-serving" /></h3>
      <p class="muted small">
        {#if anyServing}
          This node is serving DHCPv4 addresses. Switching off returns every pool to listen-only
          and keeps existing leases in the store.
        {:else}
          Pools start in listen-only mode until an administrator switches serving on after safety
          checks pass.
        {/if}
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
    disabled={!enabled || !hasPools}
    onDone={onchanged}
  />
</article>
