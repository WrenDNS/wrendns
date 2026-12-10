<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-910, API-901 (T43.7; ADR-1124 point 20, design 8.4) — the Cluster page's banner over the
  // node table: "Version 1.4.0 is available for 3 of 4 nodes" with Update (admins; operators see the
  // plan), or the rollout under way, paused or stopped with a way to its view. Viewers read it only.
  import { can } from '../session.svelte';
  import { activeRollout, behind, canOffer, openUpdate, rolloutReason, updates } from '../updates.svelte';
  import HelpButton from './HelpButton.svelte';

  const o = $derived(updates.overview);
  const r = $derived(activeRollout(o));
  const late = $derived(behind(o));
  const done = $derived(r ? r.steps.filter((s) => s.state === 'updated').length : 0);
</script>

{#if r}
  <div class="notice {r.state === 'stopped' ? 'warn' : ''} banner" role="status" data-testid="update-banner" data-state={r.state}>
    {#if r.state === 'stopped'}
      <strong>The update to {r.targetVersion} stopped</strong>{r.reason ? `: ${rolloutReason(r.reason)}` : ''}. {done} of {r.steps.length} nodes updated.
    {:else}
      <strong>Updating to {r.targetVersion}</strong>: {done} of {r.steps.length} nodes updated{r.state === 'paused' ? `; paused: ${rolloutReason(r.reason)}` : ''}.
    {/if}
    <button onclick={() => openUpdate('progress')} data-testid="update-banner-progress">{r.state === 'stopped' ? 'Review' : 'View progress'}</button>
    <HelpButton id="update-rollout" />
  </div>
{:else if o?.available && late.length}
  <div class="notice banner" role="status" data-testid="update-banner" data-state="available">
    <strong>Version {o.available.version} is available</strong>
    {o.nodes.length === 1 ? 'for this node' : `for ${late.length} of ${o.nodes.length} nodes`}.
    {#if o.available.notesUrl?.startsWith('https://')}<a href={o.available.notesUrl} target="_blank" rel="noreferrer">What's new</a>{/if}
    {#if can('admin') && canOffer(o)}
      <button class="primary" onclick={() => openUpdate('plan')} data-testid="update-open">Update</button>
    {:else if can('operator')}
      <button onclick={() => openUpdate('plan')} data-testid="update-plan-open">See the plan</button>
    {/if}
    <HelpButton id="update-rollout" />
  </div>
{/if}

<style>
  .banner {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
    align-items: center;
    margin-bottom: var(--space-3);
  }
</style>
