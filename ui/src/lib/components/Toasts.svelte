<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: FLT-005, OBS-903 (T58.2) — what a query log action did, with Undo for 10 seconds and a link.
  // The newest message is read out by a live region of its own; the buttons stay outside it.
  import { toasts, dismiss, hold, release, type Toast } from '../toast.svelte';
  import { ActionError } from '../log-actions';
  import ErrorNote from './ErrorNote.svelte';

  let failed = $state<unknown>(null);
  let failTimer: ReturnType<typeof setTimeout> | undefined;
  const newest = $derived(toasts.items.at(-1)?.text ?? '');

  function fail(e: unknown) {
    failed = e;
    clearTimeout(failTimer);
    failTimer = setTimeout(() => (failed = null), 15_000);
  }
  // A new action clears an old failure.
  $effect(() => {
    void toasts.items.length;
    failed = null;
  });

  function leave(t: Toast) {
    // Focus was inside the toast: give it back to the row's button.
    const had = document.getElementById(`toast-${t.id}`)?.contains(document.activeElement);
    dismiss(t.id);
    if (had && t.back?.isConnected) t.back.focus();
  }
  async function undo(t: Toast) {
    leave(t);
    try {
      failed = null;
      await t.undo?.();
    } catch (e) {
      fail(e);
    }
  }
  // An action made from the keyboard moves the focus to its Undo (after the menu has given its focus back).
  $effect(() => {
    const t = toasts.items.find((x) => x.focus);
    if (!t) return;
    t.focus = false;
    setTimeout(() => {
      const el = document.getElementById(`toast-${t.id}`);
      (el?.querySelector<HTMLElement>('[data-testid="toast-undo"]') ?? el?.querySelector<HTMLElement>('[data-testid="toast-link"]'))?.focus();
    }, 50);
  });
</script>

<div class="sr-only" role="status" aria-live="polite" data-testid="toasts-live">{newest}</div>
<div class="toasts" data-testid="toasts">
  {#each toasts.items as t (t.id)}
    <div class="toast" id={`toast-${t.id}`} data-testid="toast" data-seq={t.id} role="group" aria-label="Done" onmouseenter={() => hold(t.id)} onmouseleave={() => release(t.id)} onfocusin={() => hold(t.id)} onfocusout={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node | null)) release(t.id); }}>
      <span>{t.text}</span>
      <a href={t.link.href} data-testid="toast-link">{t.link.label}</a>
      {#if t.undo}<button type="button" class="link" data-testid="toast-undo" onclick={() => undo(t)}>Undo</button>{/if}
      <button type="button" class="link" aria-label="Dismiss" onclick={() => leave(t)}>×</button>
    </div>
  {/each}
  {#if failed}
    <div class="toast" data-testid="toast-failed">
      <ErrorNote error={failed} />
      {#if failed instanceof ActionError}<a href={failed.link.href}>{failed.link.label}</a>{/if}
      <button type="button" class="link" aria-label="Dismiss" onclick={() => (failed = null)}>×</button>
    </div>
  {/if}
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
