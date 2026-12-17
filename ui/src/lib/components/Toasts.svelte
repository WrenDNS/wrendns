<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: FLT-005, OBS-903 (T58.2) — what a query log action did, with Undo for 10 seconds and a link.
  import { toasts, dismiss } from '../toast.svelte';
  import ErrorNote from './ErrorNote.svelte';

  let failed = $state<unknown>(null);
  async function undo(id: number, f?: () => Promise<void>) {
    dismiss(id);
    if (!f) return;
    try {
      failed = null;
      await f();
    } catch (e) {
      failed = e;
    }
  }
</script>

<div class="toasts" role="status" aria-live="polite" data-testid="toasts">
  {#each toasts.items as t (t.id)}
    <div class="toast" data-testid="toast">
      <span>{t.text}</span>
      <a href={t.link.href} data-testid="toast-link">{t.link.label}</a>
      {#if t.undo}<button type="button" class="link" data-testid="toast-undo" onclick={() => undo(t.id, t.undo)}>Undo</button>{/if}
      <button type="button" class="link" aria-label="Dismiss" onclick={() => dismiss(t.id)}>×</button>
    </div>
  {/each}
  {#if failed}<div class="toast"><ErrorNote error={failed} /></div>{/if}
</div>

<style>
  .toasts {
    position: fixed;
    right: var(--space-4);
    bottom: var(--space-4);
    z-index: 50;
    display: grid;
    gap: 8px;
    max-width: min(460px, calc(100vw - 32px));
  }
  .toast {
    display: flex;
    flex-wrap: wrap;
    gap: 6px 12px;
    align-items: center;
    padding: 10px 14px;
    background: var(--surface);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-md);
    box-shadow: var(--shadow-float);
    font-size: 13px;
  }
</style>
