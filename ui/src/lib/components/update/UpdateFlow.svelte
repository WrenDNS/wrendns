<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-910, API-901, NFR-008 (T43.7; ADR-1124 point 20, design 8.4 "Bundle") — the update chunk:
  // the dialog with the plan, the progress and failure views and the OIDC return page, in one panel.
  // Loaded at the first click on Update (or on the return from the identity provider), never before.
  import Drawer from '../Drawer.svelte';
  import { closeUpdate, openUpdate, updateFlow, updates } from '../../updates.svelte';
  import PlanView from './PlanView.svelte';
  import ProgressView from './ProgressView.svelte';
  import ReturnView from './ReturnView.svelte';

  const single = $derived((updates.overview?.nodes.length ?? 1) <= 1);
  const title = $derived(
    updateFlow.view === 'plan'
      ? single
        ? 'Update this node'
        : 'Update the cluster'
      : updateFlow.view === 'progress'
        ? 'Update progress'
        : 'Back from your sign-in',
  );
</script>

<Drawer {title} onclose={closeUpdate}>
  <div data-testid="update-dialog" data-view={updateFlow.view}>
    {#if updateFlow.view === 'plan'}
      {#key updateFlow.newer}
        <PlanView newer={updateFlow.newer} onstarted={() => openUpdate('progress')} />
      {/key}
    {:else if updateFlow.view === 'progress'}
      <ProgressView onnewer={() => openUpdate('plan', true)} />
    {:else}
      <ReturnView onprogress={() => openUpdate('progress')} />
    {/if}
  </div>
</Drawer>
