<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-910 (T43.7, design 7.2, 8.4) — a command to run on a node, in a box with a Copy button.
  let { cmd, testid = 'copy-box' }: { cmd: string; testid?: string } = $props();
  let copied = $state(false);

  async function copy() {
    try {
      await navigator.clipboard.writeText(cmd);
      copied = true;
      setTimeout(() => (copied = false), 2000);
    } catch {
      // A plain-HTTP page has no clipboard: the command stays selectable.
    }
  }
</script>

<div class="copy" data-testid={testid}>
  <code>{cmd}</code>
  <button class="small" onclick={copy} aria-label="Copy the command">{copied ? 'Copied' : 'Copy'}</button>
</div>

<style>
  .copy {
    display: flex;
    gap: var(--space-2);
    align-items: center;
    margin: var(--space-1) 0;
    max-width: 100%;
  }
  code {
    flex: 1;
    overflow-x: auto;
    white-space: nowrap;
    padding: var(--space-1) var(--space-2);
    background: var(--surface-2);
    border-radius: var(--radius-sm);
    user-select: all;
  }
</style>
