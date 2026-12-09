<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-912 (T55.2; ADR-1139) — the names a companion with the block:write scope is blocking:
  // a banner while it has active entries, the list (domain, reason, ends in) and Remove / Remove all.
  // Zero `<style>` to stay inside the ADR-1020 bundle budget.
  import { api, type S } from '../api';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  let { id, label }: { id: string; label: string } = $props();

  let data = $state<S['CompanionBlocks'] | null>(null);
  let error = $state<unknown>(null);
  let busy = $state(false);
  let confirmAll = $state(false);

  function load() {
    api
      .companionBlocks(id)
      .then((r) => {
        data = r;
        error = null;
      })
      .catch((e) => (error = e));
  }
  $effect(load);

  function ends(secs?: number | null): string {
    if (secs == null) return '—';
    if (secs < 90) return `${secs} s`;
    if (secs < 5400) return `${Math.round(secs / 60)} min`;
    if (secs < 129600) return `${Math.round(secs / 3600)} h`;
    return `${Math.round(secs / 86400)} d`;
  }

  async function removeOne(entry: string) {
    busy = true;
    try {
      await api.deleteCompanionBlock(id, entry);
      load();
    } catch (e) {
      error = e;
    } finally {
      busy = false;
    }
  }

  async function removeAll() {
    busy = true;
    try {
      await api.deleteCompanionBlocks(id);
      confirmAll = false;
      load();
    } catch (e) {
      error = e;
    } finally {
      busy = false;
    }
  }
</script>

<div data-testid={`companion-blocks-${id}`}>
  <ErrorNote {error} />
  {#if data && data.items.length > 0}
    <div class="notice warn small" data-testid={`companion-blocks-banner-${id}`}>
      <strong>{label} is blocking {data.items.length} name{data.items.length === 1 ? '' : 's'} for your network.</strong>
      Each entry ends by itself; remove any you don't want. <HelpButton id="companion-blocks" />
      <table>
        <thead><tr><th>Domain</th><th>Reason</th><th>Ends in</th><th></th></tr></thead>
        <tbody>
          {#each data.items as b (b.entry)}
            <tr data-testid={`companion-block-${id}-${b.entry}`}>
              <td class="mono">{b.domain}</td>
              <td>{b.reason}</td>
              <td>{ends(b.expires_in)}</td>
              <td class="num">
                <button class="link small" disabled={busy} onclick={() => removeOne(b.entry)} data-testid={`companion-block-remove-${id}-${b.entry}`}>
                  Remove
                </button>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
      {#if confirmAll}
        <div class="row">
          <span>Remove all {data.items.length} entries of {label}?</span>
          <button class="danger small" disabled={busy} onclick={removeAll} data-testid={`companion-blocks-all-go-${id}`}>Remove all</button>
          <button class="small" disabled={busy} onclick={() => (confirmAll = false)}>Cancel</button>
        </div>
      {:else}
        <button class="small" disabled={busy} onclick={() => (confirmAll = true)} data-testid={`companion-blocks-all-${id}`}>
          Remove all
        </button>
      {/if}
    </div>
  {:else if data}
    <p class="muted small" data-testid={`companion-blocks-none-${id}`}>
      {label} may block names (block:write); it has no active entries. <HelpButton id="companion-blocks" />
    </p>
  {/if}
</div>
