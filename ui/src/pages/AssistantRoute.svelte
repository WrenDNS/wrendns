<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  import LoadFailed from '../lib/components/LoadFailed.svelte';
  // REQ: AGT-901, API-913 (T59.3; ADR-1149; design §11) — the Assistant page is a lazy-loaded
  // chunk so the rest of the console does not carry the chat view, Markdown parser, or SSE reader.
  const page = import('./Assistant.svelte');
</script>

{#await page then m}
  {@const Page = m.default}
  <Page />
{:catch error}
  <div class="page"><p role="alert"><LoadFailed what="The Assistant page" {error} /></p></div>
{/await}
