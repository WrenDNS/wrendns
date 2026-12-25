<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-005, NFR-008 — a part of the UI that loads when it is opened didn't come. Its file name belongs to
  // one build, so a page that was opened before the node changed its version asks for a file that is
  // gone, and only a reload helps. It is offered and not done: a form on the page may have unsaved text.
  let { what, error }: { what: string; error: unknown } = $props();
  const entry = (text: string) => /\/assets\/index-[\w-]+\.js/.exec(text)?.[0];

  /** Whether the node serves another build than the one that runs here. */
  async function changed(): Promise<boolean> {
    const mine = entry([...document.scripts].map((s) => s.src).join(' '));
    const now = entry(await (await fetch('/', { cache: 'no-store' })).text());
    return !!mine && !!now && mine !== now;
  }
</script>

{#await changed().catch(() => false)}
  {what} didn't load.
{:then newer}
  {#if newer}
    WrenDNS now runs a different version than this page. Reload the page to continue.
  {:else}
    {what} didn't load. <span class="small muted">({String(error)})</span>
  {/if}
  <button type="button" onclick={() => location.reload()} data-testid="load-failed-reload">Reload the page</button>
{/await}
