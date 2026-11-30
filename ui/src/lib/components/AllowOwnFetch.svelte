<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: UPS-009, OBS-902 (T26.8, ADR-1122 section 7) — a fetch the node made itself failed because one of its own
  // block lists blocks the server's name (`blocked_by_own_list`). This names the list and the host and offers
  // "Allow this name": a quick rule that allows the name for everyone (an operator's change, audited like every
  // configuration change). Viewers read the message and are told who can change it.
  import { api } from '../api';
  import { can } from '../session.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  let { host, list, testid = 'own-block' }: { host: string; list: string; testid?: string } = $props();
  let busy = $state(false);
  let error = $state<unknown>(null);
  let done = $state(false);

  async function allow() {
    busy = true;
    error = null;
    try {
      await api.putRule(`own-fetch-${host.replace(/[^a-z0-9]+/gi, '-').toLowerCase()}`, {
        action: 'allow',
        domain: host,
        note: `Allowed so this node's own download from ${host} works (it was blocked by the list ${list}).`,
      });
      done = true;
    } catch (e) {
      error = e;
    } finally {
      busy = false;
    }
  }
</script>

<span data-testid={testid}>
  This node's own list <b data-testid="{testid}-list">{list}</b> blocks <code data-testid="{testid}-host">{host}</code>, which the node
  needs for its own download<HelpButton id="blocked-by-own-list" />.
  {#if done}
    <span class="ok" role="status" data-testid="{testid}-allowed">The name is allowed now; the next attempt will reach it.</span>
  {:else if can('operator')}
    <button type="button" class="link" disabled={busy} onclick={allow} data-testid="{testid}-allow">Allow this name</button>
  {:else}
    <span class="muted" data-testid="{testid}-ask">An operator can allow this name.</span>
  {/if}
  <ErrorNote {error} />
</span>
