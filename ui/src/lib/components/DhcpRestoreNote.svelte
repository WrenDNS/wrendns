<script lang="ts">
  // SPDX-License-Identifier: AGPL-3.0-or-later
  // REQ: CLU-903, OPS-008, API-901 (T51.4 AC2; ADR-1132 point 17) — single-node DHCP restore
  // exception pointer shown on the DHCP page's "lease store restored" card and on the backup and
  // support screens when DHCP is enabled/serving on this node.
  import { onMount } from 'svelte';
  import { api } from '../api';
  import HelpButton from './HelpButton.svelte';

  let {
    always = false,
    linkToDhcp = false,
    testid = 'dhcp-restore-pointer',
  }: {
    always?: boolean;
    linkToDhcp?: boolean;
    testid?: string;
  } = $props();

  let show = $state(false);
  const visible = $derived(always || show);

  onMount(() => {
    if (always) return;
    void api
      .dhcpStatus()
      .then((s) => {
        show = s.enabled || (s.pools?.length ?? 0) > 0;
      })
      .catch(() => {
        show = false;
      });
  });
</script>

{#if visible}
  <div class="notice warn small" role="note" data-testid={testid}>
    <strong>Single-node DHCP restore:</strong> Restoring an old disk image or data directory, or rebuilding from a
    configuration backup taken before a lease-time raise, without the typed <strong>Mark lease store restored</strong>
    action can hand one IPv4 address to two devices (no extra wait is added).
    {#if linkToDhcp}
      Open <a href="#/dhcp">DHCP</a> and run <strong>Mark lease store restored</strong> after restoring.
    {:else}
      Run this typed action right after restoring.
    {/if}
    <HelpButton id="dhcp-restore-exception" />
  </div>
{/if}
