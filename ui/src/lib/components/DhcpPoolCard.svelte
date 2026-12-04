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

  const STATE_LABEL: Record<string, string> = { serving: 'serving', listen_only: 'listen-only', off: 'off' };
  const STATE_CLASS: Record<string, string> = { serving: 'ok', listen_only: 'info' };
  const HELD_BACK: Record<string, string> = {
    listen_only_at_start: 'Listen-only until switched on',
    minimum_listen_only: 'Waiting for minimum listen-only time',
    other_server_seen: 'Another DHCP server was seen on this network',
    unifi_overlap: 'Overlaps a router network with DHCP enabled',
    waiting: 'Safety wait in progress',
    store_not_checked: 'Lease store is not checked or current',
    not_active: 'This node is not the active DHCP node',
    unreadable: 'Socket or lease store unavailable',
  };
  const fmtDur = (s: number) =>
    s <= 0 ? '0s' : s >= 3600 ? `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m` : s >= 60 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${s}s`;
</script>

<article class="card dhcp-stack" data-testid="dhcp-pool-card">
  <div class="card-head">
    <div>
      <h3 class="mono">{pname}</h3>
      <div class="muted small mono">{p.network}</div>
    </div>
    <div class="row">
      <span class="badge {STATE_CLASS[status?.state ?? ''] ?? ''}" data-testid="dhcp-pool-state">
        {STATE_LABEL[status?.state ?? ''] ?? 'off'}
      </span>
      {#if entry.setByFile}
        <span class="badge" data-testid="dhcp-pool-set-by-file">set by file</span>
      {:else}
        <span class="badge">API</span>
      {/if}
    </div>
  </div>

  {#if status?.heldBack}
    <p class="notice small" data-testid="dhcp-pool-held-back">
      Serving held back: {HELD_BACK[status.heldBack] ?? status.heldBack}
    </p>
  {/if}

  {#if status?.unifiUnreadable}
    <p class="notice warn small" data-testid="dhcp-pool-unifi-unreadable">
      A configured UniFi gateway could not be read; router DHCP overlap could not be verified.
    </p>
  {/if}

  <dl class="dhcp-meta small">
    <div>
      <dt>Range</dt>
      <dd class="mono">{p.range_start} – {p.range_end}</dd>
    </div>
    {#if status}
      <div>
        <dt>Use</dt>
        <dd class="mono" data-testid="dhcp-pool-usage">{status.active} / {status.total}</dd>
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
            {status.wait.cause} — ends in <span class="mono">{fmtDur(status.wait.endsInSecs)}</span>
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
    {#if p.router}<div><dt>Router</dt><dd class="mono">{p.router}</dd></div>{/if}
    {#if p.domain}<div><dt>Domain</dt><dd class="mono">{p.domain}</dd></div>{/if}
    {#if p.dns && p.dns.length > 0}<div><dt>DNS</dt><dd class="mono">{p.dns.join(', ')}</dd></div>{/if}
    {#if p.exclusions && p.exclusions.length > 0}<div><dt>Exclusions</dt><dd class="mono">{p.exclusions.join(', ')}</dd></div>{/if}
  </dl>

  {#if admin}
    <div class="row">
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
