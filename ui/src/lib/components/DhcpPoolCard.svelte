<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: OPS-008, OPS-905, CLU-903 (T51.3 stage 2, ADR-1132) — one DHCP pool card showing both
  // configured settings and live runtime state: state badge, range, usage, active node, running
  // wait (reason and end), unanswered/renewed counts, serving held-back reason, and foreign
  // servers seen.
  import type { S } from '../api';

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
    entry: S['DhcpPoolEntry'];
    status?: S['DhcpPoolStatusInfo'] | null;
    admin?: boolean;
    confirmDelete?: boolean;
    busy?: boolean;
    onedit: () => void;
    onaskdelete: () => void;
    onconfirmdelete: () => void;
    oncanceldelete: () => void;
  } = $props();

  const p = $derived(entry.pool);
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

  const rows = $derived.by(() => {
    const out: [string, string, string?][] = [['Range', `${p.range_start} – ${p.range_end}`]];
    if (status) {
      out.push(['Use', `${status.active} / ${status.total}`, 'dhcp-pool-usage']);
      if (status.activeNode) out.push(['Active node', status.activeNode, 'dhcp-pool-active-node']);
      if (status.wait) {
        out.push([
          `Wait (${status.wait.kind})`,
          `${status.wait.cause} — ends in ${fmtDur(status.wait.endsInSecs)}`,
          'dhcp-pool-wait',
        ]);
      }
      out.push(['Asked unanswered', String(status.askedUnanswered), 'dhcp-pool-unanswered']);
      out.push(['Renewed in wait', String(status.renewedInWait), 'dhcp-pool-renewed']);
      if (status.serversSeen?.length) {
        out.push(['Other servers seen', status.serversSeen.map((s) => s.addr).join(', '), 'dhcp-pool-servers']);
      }
      if (status.conflicts > 0) out.push(['Conflicts', String(status.conflicts), 'dhcp-pool-conflicts']);
    }
    const prevL = p.previous_lease_time_secs ? ` (prev ${p.previous_lease_time_secs} s)` : '';
    const prevM = p.previous_mclt_secs ? ` (prev ${p.previous_mclt_secs} s)` : '';
    out.push(['Lease time', `${p.lease_time_secs ?? 86400} s${prevL}`]);
    out.push(['MCLT', `${p.mclt_secs ?? 900} s${prevM}`]);
    if (p.router) out.push(['Router', p.router]);
    if (p.domain) out.push(['Domain', p.domain]);
    if (p.dns?.length) out.push(['DNS', p.dns.join(', ')]);
    if (p.exclusions?.length) out.push(['Exclusions', p.exclusions.join(', ')]);
    return out;
  });
</script>

<article class="card dhcp-stack" data-testid="dhcp-pool-card">
  <div class="card-head">
    <div>
      <h3 class="mono">{p.name ?? ''}</h3>
      <div class="muted small mono">{p.network}</div>
    </div>
    <div class="row">
      <span class="badge {STATE_CLASS[status?.state ?? ''] ?? ''}" data-testid="dhcp-pool-state">
        {STATE_LABEL[status?.state ?? ''] ?? 'off'}
      </span>
      <span class="badge" data-testid={entry.setByFile ? 'dhcp-pool-set-by-file' : undefined}>
        {entry.setByFile ? 'set by file' : 'API'}
      </span>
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
    {#each rows as [k, v, tid] (k)}
      <div><dt>{k}</dt><dd class="mono" data-testid={tid}>{v}</dd></div>
    {/each}
  </dl>

  {#if admin}
    <div class="row">
      {#if entry.setByFile}
        <span class="muted small">Defined in configuration files (read-only here).</span>
      {:else if confirmDelete}
        <button type="button" class="danger" disabled={busy} onclick={onconfirmdelete}>Confirm delete</button>
        <button type="button" disabled={busy} onclick={oncanceldelete}>Cancel</button>
      {:else}
        <button type="button" onclick={onedit}>Edit</button>
        <button type="button" onclick={onaskdelete}>Delete</button>
      {/if}
    </div>
  {/if}
</article>
