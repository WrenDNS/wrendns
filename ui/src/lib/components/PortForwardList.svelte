<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-921 (issue #630, ADR-1254) — the port forwards of one router, read only: on the router's
  // own page and in what a companion sees.
  import type { S } from '../api';

  let { r }: { r: S['EdgeRouter'] } = $props();

  const PROTOCOL: Record<S['EdgePortProtocol'], string> = { tcp: 'TCP', udp: 'UDP', tcp_udp: 'TCP and UDP' };
  const f = $derived(r.port_forwards);
  const ports = (p: S['EdgePortRange'][] | null | undefined) =>
    p ? p.map((x) => (x.from === x.to ? `${x.from}` : `${x.from}-${x.to}`)).join(', ') : 'unknown';

  function from(s: S['EdgeSources']): string {
    if (s.limited === false) return 'anywhere';
    if (s.limited !== true) return 'unknown';
    if (s.by === 'address' && s.value) return s.value;
    if (s.by === 'firewall_group') return 'a firewall group';
    return 'some sources';
  }

  const read = $derived(f.read_time ? new Date(f.read_time).toLocaleString() : null);
</script>

<div class="small" data-testid={`port-forwards-${r.name}`}>
  {#if f.state === 'not_supported'}
    <p class="muted">Port forwards can't be read from this kind of router.</p>
  {:else if f.source === 'none'}
    <p class="muted">This node has no read of the port forwards. The primary reads this router and didn't give one.</p>
  {:else if f.state === 'not_read_yet'}
    <p class="muted">Not read yet. The list comes with the next read of the router.</p>
  {:else}
    <p class={f.state === 'failed' ? 'notice warn' : 'muted'}>
      {#if f.state === 'failed'}The last read failed.{/if}
      {#if read}Read {read}{f.source === 'primary' ? ' by the primary' : ''}.{:else}There is no list.{/if}
    </p>
    {#if f.entries && f.entries.length === 0}
      <p class="muted">The gateway has no port forwards.</p>
    {:else if f.entries}
      <div class="scroll">
        <table>
          <thead>
            <tr><th>Name</th><th>On</th><th>Protocol</th><th>Outside port</th><th>Inside</th><th>From</th><th>Interface</th></tr>
          </thead>
          <tbody>
            {#each f.entries as e, i (i)}
              <tr>
                <td>{e.name ?? 'unknown'}{#if e.unclear} <span class="badge warn">unclear</span>{/if}</td>
                <td>{e.enabled === true ? 'yes' : e.enabled === false ? 'no' : 'unknown'}</td>
                <td>{e.protocol ? PROTOCOL[e.protocol] : 'unknown'}</td>
                <td class="mono">{ports(e.outside_ports)}</td>
                <td class="mono">{e.inside_address ?? 'unknown'} port {ports(e.inside_ports)}</td>
                <td>{from(e.sources)}</td>
                <td>{e.interface ?? ''}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      {#if f.truncated}<p class="muted">The gateway has more entries than are shown.</p>{/if}
    {/if}
  {/if}
</div>

<style>
  .scroll {
    overflow-x: auto;
  }
</style>
