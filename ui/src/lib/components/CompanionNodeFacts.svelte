<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-920, API-901 (issue #612, ADR-1248) — the line on a companion's entry: whether it can read
  // what this node is and which DNS servers it asks, the switch, and this node's real answer. Off is
  // saved at once; a new right is a guarded change.
  import { api, type S } from '../api';
  import ErrorNote from './ErrorNote.svelte';
  import GuardedChange from './GuardedChange.svelte';
  import HelpButton from './HelpButton.svelte';

  let {
    c,
    items,
    version = undefined,
    onRefused,
    onDone,
  }: {
    c: S['CompanionEntry'];
    /** The registry as the guarded change takes it. */
    items: { id: string; node_facts?: string }[];
    /** REQ: API-906 (ADR-1253) - the `version` of the list that `items` are from. */
    version?: string | null;
    /** `true`: the card has dealt with the refusal. */
    onRefused: (e: unknown) => boolean;
    onDone: () => void;
  } = $props();

  const TRAFFIC: Record<S['NodeFactsTrafficKind'], string> = {
    name_lookup: 'Looks up the address of a server that it calls',
    certificate_check: 'Checks the proof for a certificate',
    record_check: 'Checks a delegation record',
    dns_update: 'Writes records with DNS UPDATE',
    network_dns_check: "Checks the network's DNS servers",
    listener_probe: 'Probes the extra listener addresses',
    root_zone_copy: 'Copies the root zone',
  };

  let asking = $state(false);
  let busy = $state(false);
  let error = $state<unknown>(null);
  let seen = $state<S['CompanionNodeFacts'] | null>(null);

  // The companion `xdr` has the right without being set; any other has none.
  const automaticIsOn = $derived(c.id === 'xdr');
  const words = $derived(`${c.nodeFactsAllowed ? 'On' : 'Off'}${c.nodeFacts === 'automatic' ? ' (automatic)' : ''}`);
  // `xdr` with nothing set and no right: the node doesn't know that every node is upgraded.
  const waits = $derived(automaticIsOn && c.nodeFacts === 'automatic' && !c.nodeFactsAllowed);
  const value = $derived({
    companion: items.map((i) => (i.id === c.id ? { ...i, node_facts: automaticIsOn && !waits ? 'automatic' : 'on' } : i)),
  });

  async function toggle(e: Event) {
    error = null;
    if (!c.nodeFactsAllowed) {
      // The switch moves when the guarded change is applied.
      e.preventDefault();
      asking = true;
      return;
    }
    busy = true;
    try {
      await api.patchCompanion(c.id, { nodeFacts: automaticIsOn ? 'off' : 'automatic' }, version);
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
      seen = await api.companionNodeFacts(c.id);
    } catch (x) {
      error = x;
    }
  }

  const list = (a: string[]) => a.join(', ') || 'none known';
  const servers = (a: S['NodeFactsServer'][]) => a.map((s) => `${s.host} port ${s.port}`).join(', ');
</script>

<div class="small my2" data-testid={`companion-node-facts-${c.id}`}>
  <label class="switch small">
    <input type="checkbox" role="switch" checked={c.nodeFactsAllowed} disabled={busy} onclick={toggle} data-testid={`companion-node-facts-switch-${c.id}`} />
    Can read what this node is and which DNS servers it asks
  </label>
  <span class="muted" data-testid={`companion-node-facts-state-${c.id}`}>{words}</span>
  <HelpButton id="companion-node-facts" />
  <button class="link small" onclick={show} data-testid={`companion-node-facts-show-${c.id}`}>{seen ? 'Hide' : 'What it sees'}</button>
  <ErrorNote {error} />
  {#if waits}
    <div class="muted" data-testid={`companion-node-facts-waits-${c.id}`}>The default starts when this node knows that every node is upgraded. It also waits on a member that has no connection to every other member (for example a replica in a cluster of three or more with manual failover). If all nodes are upgraded already, turn it on here.</div>
  {/if}
  {#if asking && !c.nodeFactsAllowed}
    <GuardedChange
      id="companions"
      label={`Let ${c.label} read this node's facts`}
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
    <div class="notice" data-testid={`companion-node-facts-view-${c.id}`}>
      <p>
        {#if !c.nodeFactsAllowed}<strong>{c.label} can't read this now.</strong>{/if}
        The answer of node <code>{seen.node}</code> at {new Date(seen.time).toLocaleString()}. It counts for {Math.round(seen.valid_for_s / 60)} minutes.
      </p>
      <p>Own addresses: <code>{list(seen.addresses)}</code></p>
      <p>Answers DNS on:</p>
      <ul>
        {#each seen.listeners as l (`${l.protocol}-${l.port}`)}
          <li>{l.protocol} port {l.port}: <code>{list(l.addresses)}</code></li>
        {/each}
      </ul>
      {#each seen.shared_addresses as s (s.address)}
        <p>Shared address <code>{s.address}</code>: {s.held ? 'this node holds it now' : 'this node does not hold it now'}</p>
      {/each}
      <p>{seen.resolves_from_root ? 'Resolves from the root servers itself: it asks name servers on port 53.' : 'Does not resolve from the root servers itself.'}</p>
      <p>Upstreams:</p>
      <ul>
        {#each seen.upstreams as u (u.name)}
          <li>
            {u.name}: {u.protocol}
            {#if u.host}<code>{u.host}</code>{/if} port {u.port}{#if u.addresses.length}, at <code>{u.addresses.join(', ')}</code>{/if}
            {#if u.host_shortened}<span class="muted">(host name shortened)</span>{/if}
            {#if u.through_proxy}<span class="muted">(through a proxy)</span>{/if}
          </li>
        {/each}
      </ul>
      {#if seen.dns_traffic.length}
        <p>Other DNS traffic:</p>
        <ul>
          {#each seen.dns_traffic as t (t.kind)}
            <li>{TRAFFIC[t.kind]}{#if t.zones.length} of <code>{t.zones.join(', ')}</code>{/if}{#if t.servers.length}: <code>{servers(t.servers)}</code>{/if}</li>
          {/each}
        </ul>
      {/if}
      {#each seen.links as l (l.kind)}
        <p>Cloud tunnel to <code>{l.host}</code> port {l.port}</p>
      {/each}
      {#each seen.planned as p (`${p.kind}-${p.state}`)}
        <p>
          {p.kind === 'update_rollout' ? 'Update rollout' : 'Certificate renewal'}: {p.state}{#if p.start}, start {new Date(p.start).toLocaleString()}{/if}
        </p>
      {/each}
    </div>
  {/if}
</div>
