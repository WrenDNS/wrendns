<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-919, CLD-903 (ADR-1242) — in the form for the cluster's certificate: offers the name by which companions
  // find WrenDNS, when the names don't cover it yet. Nothing is added by itself: each name is public for ever.
  import { api } from '../api';

  let { names = $bindable() }: { names: string } = $props();
  let name = $state('');
  $effect(() => {
    api.nameGrants().then(
      (l) => (name = l.discovery?.state === 'on' ? (l.discovery.names?.[0] ?? '') : ''),
      () => (name = ''), // only an offer
    );
  });
  const have = $derived(names.toLowerCase().split(/[\s,]+/));
  const covered = $derived(have.includes(name) || have.includes(name.replace(/^[^.]+/, '*')));
</script>

{#if name && !covered}
  <p class="small muted" data-testid="cert-companion">
    Companions also find WrenDNS at <code>{name}</code>, which these names don't cover.
    <button type="button" class="link small" onclick={() => (names = `${names.trim()}\n${name}`.trim())} data-testid="cert-companion-add">Add it</button>
  </p>
{/if}
