<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: DSC-918, API-011 (T31.11c) - the "?" beside a part of the companion's pages: opens a
  // panel with the topic from docs/help/topics.json (bundled at build time, `cmdb-companion-*`
  // topics only). Escape or Close shuts it; it never blocks the page underneath.
  import topics from 'virtual:cmdb-help';

  let { id }: { id: string } = $props();
  const t = $derived(topics.find((x) => x.id === id));
  let open = $state(false);
  let panel = $state<HTMLElement>();

  $effect(() => {
    if (open) panel?.focus();
  });
</script>

<button
  type="button"
  class="help-btn"
  aria-label={t ? `Help: ${t.title}` : 'Help'}
  title={t?.title ?? 'Help'}
  data-help={id}
  aria-expanded={open}
  onclick={() => (open = !open)}>?</button
>
{#if open}
  <div
    class="help-panel"
    data-testid="help-panel"
    role="dialog"
    aria-label={t?.title ?? 'Help'}
    tabindex="-1"
    bind:this={panel}
    onkeydown={(e) => {
      if (e.key === 'Escape') open = false;
    }}
  >
    <header>
      <h3>{t?.title ?? id}</h3>
      <button type="button" class="link" onclick={() => (open = false)}>Close</button>
    </header>
    {#if t}
      <p class="lead">{t.summary}</p>
      {#if t.when}<p><strong>When:</strong> {t.when}</p>{/if}
      {#if t.example}<p><strong>Example:</strong> {t.example}</p>{/if}
      {#if t.caution}<p class="caution"><strong>Careful:</strong> {t.caution}</p>{/if}
      <p class="muted">{t.term}</p>
    {:else}
      <p>No help text for this yet.</p>
    {/if}
  </div>
{/if}
