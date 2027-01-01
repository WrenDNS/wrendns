<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-921, API-901 (issue #630, ADR-1254) — the line on a companion's entry: whether it can read
  // which ports the gateway opens to the internet, the switch, and what it sees. Off is saved at
  // once; a new right is a guarded change.
  import { api, type S } from '../api';
  import ErrorNote from './ErrorNote.svelte';
  import GuardedChange from './GuardedChange.svelte';
  import HelpButton from './HelpButton.svelte';
  import PortForwardList from './PortForwardList.svelte';

  let {
    c,
    items,
    version = undefined,
    onRefused,
    onDone,
  }: {
    c: S['CompanionEntry'];
    /** The registry as the guarded change takes it. */
    items: { id: string; edge_facts?: string }[];
    /** REQ: API-906 (ADR-1253) - the `version` of the list that `items` are from. */
    version?: string | null;
    /** `true`: the card has dealt with the refusal. */
    onRefused: (e: unknown) => boolean;
    onDone: () => void;
  } = $props();

  let asking = $state(false);
  let busy = $state(false);
  let error = $state<unknown>(null);
  let seen = $state<S['CompanionEdgeFacts'] | null>(null);

  // The companion `xdr` has the right without being set; any other has none.
  const automaticIsOn = $derived(c.id === 'xdr');
  const words = $derived(`${c.edgeFactsAllowed ? 'On' : 'Off'}${c.edgeFacts === 'automatic' ? ' (automatic)' : ''}`);
  // `xdr` with nothing set and no right: the node doesn't know that every node is upgraded.
  const waits = $derived(automaticIsOn && c.edgeFacts === 'automatic' && !c.edgeFactsAllowed);
  const value = $derived({
    companion: items.map((i) => (i.id === c.id ? { ...i, edge_facts: automaticIsOn && !waits ? 'automatic' : 'on' } : i)),
  });

  async function toggle(e: Event) {
    error = null;
    if (!c.edgeFactsAllowed) {
      // The switch moves when the guarded change is applied.
      e.preventDefault();
      asking = true;
      return;
    }
    busy = true;
    try {
      await api.patchCompanion(c.id, { edgeFacts: automaticIsOn ? 'off' : 'automatic' }, version);
      seen = null;
      onDone();
    } catch (x) {
      if (!onRefused(x)) error = x;
    } finally {
      busy = false;
    }
  }

  async function show() {
    if (seen) {
      seen = null;
      return;
    }
    error = null;
    try {
      seen = await api.companionEdgeFacts(c.id);
    } catch (x) {
      error = x;
    }
  }
</script>

<div class="small my2" data-testid={`companion-edge-facts-${c.id}`}>
  <label class="switch small">
    <input type="checkbox" role="switch" checked={c.edgeFactsAllowed} disabled={busy} onclick={toggle} data-testid={`companion-edge-facts-switch-${c.id}`} />
    Can read which ports the gateway opens to the internet
  </label>
  <span class="muted" data-testid={`companion-edge-facts-state-${c.id}`}>{words}</span>
  <HelpButton id="companion-edge-facts" />
  <button class="link small" onclick={show} data-testid={`companion-edge-facts-show-${c.id}`}>{seen ? 'Hide' : 'What it sees'}</button>
  <ErrorNote {error} />
  {#if waits}
    <div class="muted">The default starts when this node knows that every node is upgraded. If all nodes are upgraded already, turn it on here.</div>
  {/if}
  {#if asking && !c.edgeFactsAllowed}
    <GuardedChange
      id="companions"
      label={`Let ${c.label} read the gateway's port forwards`}
      startLabel="Review change"
      {value}
      options={version ? { listVersion: version } : null}
      {onRefused}
      onDone={() => {
        asking = false;
        onDone();
      }}
    />
    <button class="link small" onclick={() => (asking = false)}>Cancel</button>
  {/if}
  {#if seen}
    <div class="notice" data-testid={`companion-edge-facts-view-${c.id}`}>
      <p>
        {#if !c.edgeFactsAllowed}<strong>{c.label} can't read this now.</strong>{/if}
        The answer of node <code>{seen.node}</code> at {new Date(seen.time).toLocaleString()}. It is what the gateway's settings say, not a proof that a port can be reached: UPnP, IPv6 and other firewall rules are not in it.
      </p>
      {#each seen.routers as r (r.name)}
        <p><strong>{r.name}</strong></p>
        <PortForwardList {r} />
      {:else}
        <p>No router is set up, so there is nothing to read.</p>
      {/each}
      {#if seen.truncated}
        <p data-testid={`companion-edge-facts-truncated-${c.id}`}>There are more routers than this answer holds (16). The others are not shown.</p>
      {/if}
    </div>
  {/if}
</div>
