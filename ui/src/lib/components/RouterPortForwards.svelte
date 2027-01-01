<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-921, API-901 (issue #630, ADR-1254) — the port forwards on the router's page, as a
  // companion with the right reads them. Closed at first: opening it has the router read.
  import { api, type S } from '../api';
  import { poll } from '../poll';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';
  import PortForwardList from './PortForwardList.svelte';

  let { router }: { router: string } = $props();

  let open = $state(false);
  let seen = $state<S['EdgeRouter'] | null>(null);
  let error = $state<unknown>(null);

  async function load() {
    try {
      seen = await api.routerPortForwards(router);
      error = null;
    } catch (e) {
      error = e;
    }
  }
  $effect(() => {
    if (open) return poll(load, 5_000);
  });
</script>

<div class="my2">
  <button type="button" class="link small" aria-expanded={open} onclick={() => (open = !open)} data-testid={`router-port-forwards-${router}`}>
    {open ? 'Hide the port forwards' : 'Show the port forwards'}
  </button>
  <HelpButton id="companion-edge-facts" />
  <ErrorNote {error} />
  {#if open && seen}
    <p class="small muted">What the gateway's settings say, not a proof that a port can be reached. UPnP, IPv6 and other firewall rules are not in it.</p>
    <PortForwardList r={seen} />
  {/if}
</div>
