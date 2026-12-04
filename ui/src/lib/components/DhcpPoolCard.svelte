<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: OPS-008, OPS-905, CLU-903 (T51.3 stage 2, ADR-1132) — one DHCP pool card showing both
  // configured settings and live runtime state: state badge, range, usage, active node, running
  // wait (reason and end), unanswered/renewed counts, serving held-back reason, and foreign
  // servers seen.
  import type { S } from '../api';

  type PoolEntry = S['DhcpPoolEntry'];
  type PoolStatus = S['DhcpPoolStatusInfo'];

  let {
    entry,
    status = null,
    admin = false,
    confirmDelete = false,
    busy = false,
    onedit,
    onaskdelete,
    onconfirmdelete,
    oncanceldelete,
  }: {
    entry: PoolEntry;
    status?: PoolStatus | null;
    admin?: boolean;
    confirmDelete?: boolean;
    busy?: boolean;
    onedit: () => void;
    onaskdelete: () => void;
    onconfirmdelete: () => void;
    oncanceldelete: () => void;
  } = $props();

  const p = $derived(entry.pool);
  const pname = $derived(p.name ?? '');

  function stateLabel(state: string | undefined): string {
    switch (state) {
      case 'serving':
        return 'serving';
      case 'listen_only':
        return 'listen-only';
      case 'off':
      default:
        return 'off';
    }
  }

  function stateClass(state: string | undefined): string {
    switch (state) {
      case 'serving':
        return 'ok';
      case 'listen_only':
        return 'info';
      default:
        return '';
    }
  }

  function heldBackText(reason: string): string {
    switch (reason) {
      case 'listen_only_at_start':
        return 'Listen-only until switched on';
      case 'minimum_listen_only':
        return 'Waiting for minimum listen-only time';
      case 'other_server_seen':
        return 'Another DHCP server was seen on this network';
      case 'unifi_overlap':
        return 'Overlaps a router network with DHCP enabled';
      case 'waiting':
        return 'Safety wait in progress';
      case 'store_not_checked':
        return 'Lease store is not checked or current';
      case 'not_active':
        return 'This node is not the active DHCP node';
      case 'unreadable':
        return 'Socket or lease store unavailable';
      default:
        return reason;
    }
  }

  function formatDuration(secs: number): string {
    if (secs <= 0) return '0s';
    const h = Math.floor(secs / 3600);
    const m = Math.floor((secs % 3600) / 60);
    const s = secs % 60;
    if (h > 0) return `${h}h ${m}m`;
    if (m > 0) return `${m}m ${s}s`;
    return `${s}s`;
  }
</script>

<article class="card pool-card" data-testid="dhcp-pool-card">
  <div class="card-head">
    <div>
      <h3 class="mono">{pname}</h3>
      <div class="muted small mono">{p.network}</div>
    </div>
    <div class="badges">
      <span class="badge {stateClass(status?.state)}" data-testid="dhcp-pool-state">
        {stateLabel(status?.state)}
      </span>
      {#if entry.setByFile}
        <span class="badge" data-testid="dhcp-pool-set-by-file">set by file</span>
      {:else}
        <span class="badge">API</span>
      {/if}
    </div>
  </div>

  {#if status?.heldBack}
    <p class="notice small held-back" data-testid="dhcp-pool-held-back">
      Serving held back: {heldBackText(status.heldBack)}
    </p>
  {/if}

  {#if status?.unifiUnreadable}
    <p class="notice warn small" data-testid="dhcp-pool-unifi-unreadable">
      A configured UniFi gateway could not be read; router DHCP overlap could not be verified.
    </p>
  {/if}

  <dl class="meta small">
    <div>
      <dt>Range</dt>
      <dd class="mono">{p.range_start} – {p.range_end}</dd>
    </div>
    {#if status}
      <div>
        <dt>Use</dt>
        <dd class="mono" data-testid="dhcp-pool-usage">
          {status.active} / {status.total}
        </dd>
      </div>
      {#if status.activeNode}
        <div>
          <dt>Active node</dt>
          <dd class="mono" data-testid="dhcp-pool-active-node">{status.activeNode}</dd>
        </div>
      {/if}
      {#if status.wait}
        <div>
          <dt>Wait ({status.wait.kind})</dt>
          <dd data-testid="dhcp-pool-wait">
            {status.wait.cause} — ends in <span class="mono">{formatDuration(status.wait.endsInSecs)}</span>
          </dd>
        </div>
      {/if}
      <div>
        <dt>Asked unanswered</dt>
        <dd class="mono" data-testid="dhcp-pool-unanswered">{status.askedUnanswered}</dd>
      </div>
      <div>
        <dt>Renewed in wait</dt>
        <dd class="mono" data-testid="dhcp-pool-renewed">{status.renewedInWait}</dd>
      </div>
      {#if status.serversSeen && status.serversSeen.length > 0}
        <div>
          <dt>Other servers seen</dt>
          <dd class="mono" data-testid="dhcp-pool-servers">
            {status.serversSeen.map((s) => s.addr).join(', ')}
          </dd>
        </div>
      {/if}
      {#if status.conflicts > 0}
        <div>
          <dt>Conflicts</dt>
          <dd class="mono" data-testid="dhcp-pool-conflicts">{status.conflicts}</dd>
        </div>
      {/if}
    {/if}
    <div>
      <dt>Lease time</dt>
      <dd class="mono">
        {p.lease_time_secs ?? 86400} s
        {#if p.previous_lease_time_secs}
          <span class="muted">(prev {p.previous_lease_time_secs} s)</span>
        {/if}
      </dd>
    </div>
    <div>
      <dt>MCLT</dt>
      <dd class="mono">
        {p.mclt_secs ?? 900} s
        {#if p.previous_mclt_secs}
          <span class="muted">(prev {p.previous_mclt_secs} s)</span>
        {/if}
      </dd>
    </div>
    {#if p.router}
      <div>
        <dt>Router</dt>
        <dd class="mono">{p.router}</dd>
      </div>
    {/if}
    {#if p.domain}
      <div>
        <dt>Domain</dt>
        <dd class="mono">{p.domain}</dd>
      </div>
    {/if}
    {#if p.dns && p.dns.length > 0}
      <div>
        <dt>DNS</dt>
        <dd class="mono">{p.dns.join(', ')}</dd>
      </div>
    {/if}
    {#if p.exclusions && p.exclusions.length > 0}
      <div>
        <dt>Exclusions</dt>
        <dd class="mono">{p.exclusions.join(', ')}</dd>
      </div>
    {/if}
  </dl>

  {#if admin}
    <div class="card-actions">
      {#if entry.setByFile}
        <span class="muted small">Defined in configuration files (read-only here).</span>
      {:else if confirmDelete}
        <button type="button" class="danger" disabled={busy} onclick={onconfirmdelete}>
          Confirm delete
        </button>
        <button type="button" disabled={busy} onclick={oncanceldelete}>Cancel</button>
      {:else}
        <button type="button" onclick={onedit}>Edit</button>
        <button type="button" onclick={onaskdelete}>Delete</button>
      {/if}
    </div>
  {/if}
</article>

<style>
  .pool-card {
    display: grid;
    gap: var(--space-3);
    align-content: start;
  }
  .card-head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: var(--space-2);
  }
  .card-head h3 {
    margin: 0;
  }
  .badges {
    display: flex;
    gap: var(--space-1);
    flex-wrap: wrap;
    justify-content: flex-end;
  }
  .held-back {
    margin: 0;
  }
  .meta {
    display: grid;
    gap: var(--space-1);
    margin: 0;
  }
  .meta > div {
    display: flex;
    justify-content: space-between;
    gap: var(--space-2);
  }
  .meta dt {
    color: var(--ink-muted);
  }
  .meta dd {
    margin: 0;
    text-align: right;
  }
  .card-actions {
    display: flex;
    gap: var(--space-2);
    padding-top: var(--space-2);
    border-top: 1px solid var(--border);
  }
</style>
