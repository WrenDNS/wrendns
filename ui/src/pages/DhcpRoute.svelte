<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: OPS-008 (T51.3 stage 1, ADR-1132) — the DHCP page is a lazy-loaded chunk so the rest of
  // the console does not carry it until opened.
  const page = import('./Dhcp.svelte');
</script>

{#await page then m}
  {@const Page = m.default}
  <Page />
{:catch error}
  <div class="page"><p role="alert">The DHCP page did not load: {String(error)}</p></div>
{/await}
