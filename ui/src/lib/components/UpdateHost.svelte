<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-910, NFR-008 (T43.7; design 8.4 "Bundle") — mounts the update chunk only once someone
  // opened it: the dialog, the progress and failure views and the OIDC return page are not part of the
  // main bundle and are not fetched before the first click on Update.
  import LoadFailed from './LoadFailed.svelte';
  import { updateFlow, loadUpdateFlow } from '../updates.svelte';
</script>

{#if updateFlow.open}
  {#await loadUpdateFlow()}
    <div class="notice small loading" role="status" data-testid="update-loading">Loading the update view…</div>
  {:then m}
    <m.default />
  {:catch error}
    <div class="notice bad small loading" role="alert" data-testid="update-load-failed"><LoadFailed what="The update view" {error} /></div>
  {/await}
{/if}

<style>
  .loading {
    position: fixed;
    right: var(--space-4);
    bottom: var(--space-4);
    z-index: 30;
  }
</style>
