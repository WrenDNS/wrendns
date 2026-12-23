<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: AGT-901, AGT-903 (T59.3 AC7; ADR-1149; design §§10.2, 10.4) — renders limited Markdown
  // strictly with Svelte text nodes and fixed allowlisted route links (no raw HTML markup, no images).
  import { parseSafeMarkdown, type MdInline } from '../assistant-md';

  let { text, placeholders = {} }: { text: string; placeholders?: Record<string, string> } = $props();
  const blocks = $derived(parseSafeMarkdown(text, placeholders));
</script>

{#snippet renderInlines(inlines: MdInline[])}
  {#each inlines as tok}
    {#if tok.kind === 'text'}{tok.text}{:else if tok.kind === 'code'}<code>{tok.text}</code>{:else if tok.kind === 'strong'}<strong>{@render renderInlines(tok.children)}</strong>{:else if tok.kind === 'em'}<em>{@render renderInlines(tok.children)}</em>{:else if tok.kind === 'link'}<a href={tok.href}>{tok.text}</a>{/if}
  {/each}
{/snippet}

<div class="safe-md">
  {#each blocks as block}
    {#if block.kind === 'p'}
      <p>{@render renderInlines(block.inlines)}</p>
    {:else if block.kind === 'heading'}
      {#if block.level === 3}
        <h4>{@render renderInlines(block.inlines)}</h4>
      {:else}
        <h5>{@render renderInlines(block.inlines)}</h5>
      {/if}
    {:else if block.kind === 'ul'}
      <ul>
        {#each block.items as item}
          <li>{@render renderInlines(item)}</li>
        {/each}
      </ul>
    {:else if block.kind === 'ol'}
      <ol>
        {#each block.items as item}
          <li>{@render renderInlines(item)}</li>
        {/each}
      </ol>
    {:else if block.kind === 'code'}
      <pre><code>{block.text}</code></pre>
    {/if}
  {/each}
</div>

<style>
  .safe-md {
    display: grid;
    gap: 8px;
    overflow-wrap: anywhere;
  }
  .safe-md p,
  .safe-md h4,
  .safe-md h5,
  .safe-md ul,
  .safe-md ol,
  .safe-md pre {
    margin: 0;
  }
  .safe-md p {
    white-space: pre-wrap;
  }
  .safe-md ul,
  .safe-md ol {
    padding-left: 20px;
  }
  .safe-md h4,
  .safe-md h5 {
    font-weight: 600;
  }
  .safe-md pre {
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 8px 10px;
    overflow-x: auto;
    font-family: var(--mono);
    font-size: var(--type-mono-size);
  }
</style>
