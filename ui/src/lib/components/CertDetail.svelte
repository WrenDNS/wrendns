<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-918 (design companion-certificates, section 4) - what is wrong and what to do; commands can be copied.
  import { detailLines } from '../companion-names';

  let { detail }: { detail: string } = $props();
</script>

{#each detailLines(detail) as l, i (i)}
  {#if l.command}<pre class="mono small">{l.text}</pre>{:else}<p>{l.text}</p>{/if}
{/each}

<style>
  pre {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }
</style>
