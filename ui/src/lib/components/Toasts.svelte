<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: FLT-005, OBS-903 (T58.2) — what a query log action did, with Undo for 10 seconds and a link.
  // The newest message is read out by a live region of its own; the buttons stay outside it.
  import { tick } from 'svelte';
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
  // A new toast (a higher id than any seen) clears an old failure; one expiring does not.
  let seen = 0;
  $effect(() => {
    const top = toasts.items.at(-1)?.id ?? 0;
    if (top > seen) {
      seen = top;
      failed = null;
    }
  });

  // The clock runs only while neither the pointer nor the keyboard focus is on the toast.
  const on: Record<number, { h?: boolean; f?: boolean }> = {};
  function flag(id: number, k: 'h' | 'f', v: boolean) {
    const o = (on[id] ??= {});
    o[k] = v;
    if (o.h || o.f) hold(id);
    else release(id);
  }
  async function undo(t: Toast) {
    dismiss(t.id);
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
    void tick().then(() => {
      const el = document.getElementById(`toast-${t.id}`);
      (el?.querySelector<HTMLElement>('[data-testid="toast-undo"]') ?? el?.querySelector<HTMLElement>('[data-testid="toast-link"]'))?.focus();
    });
  });
</script>

<div class="sr-only" role="status" aria-live="polite" data-testid="toasts-live">{newest}</div>
<div class="toasts" data-testid="toasts">
  {#each toasts.items as t (t.id)}
    <div class="toast" id={`toast-${t.id}`} data-testid="toast" data-seq={t.id} role="group" aria-label="Done" onmouseenter={() => flag(t.id, 'h', true)} onmouseleave={() => flag(t.id, 'h', false)} onfocusin={() => flag(t.id, 'f', true)} onfocusout={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node | null)) flag(t.id, 'f', false); }}>
      <span>{t.text}</span>
      <a href={t.link.href} data-testid="toast-link">{t.link.label}</a>
      {#if t.undo}<button type="button" class="link" data-testid="toast-undo" onclick={() => undo(t)}>Undo</button>{/if}
      <button type="button" class="link" aria-label="Dismiss" onclick={() => dismiss(t.id)}>×</button>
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
