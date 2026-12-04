<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: OPS-008, ADR-102 (T51.3 stages 2–3, ADR-1132) — Leases tab on the DHCP page. Shows MAC,
  // address, host name (hashed at privacy level 1, omitted at level 2+), client, node, state,
  // ends, reserved badge, and admin-only Reserve (S1-D reservation route) and Release (RESET)
  // buttons. At privacy level 2+ for non-admins, displays counts only.
  import { api, type S } from '../api';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  type Lease = S['DhcpLease'];

  let {
    leases,
    privacyLevel = 0,
    admin = false,
    activeCount = 0,
    onchanged = undefined,
  }: {
    leases: Lease[];
    privacyLevel?: number;
    admin?: boolean;
    activeCount?: number;
    onchanged?: () => void;
  } = $props();

  let busyMac = $state<string | null>(null);
  let confirmRelease = $state<string | null>(null);
  let error = $state<unknown>(null);
  let notice = $state('');

  const ownLeases = $derived(leases.filter((l) => l.source === 'dhcp'));
  const countsOnly = $derived(privacyLevel >= 2 && !admin);

  const fmtEnd = (u: number) => {
    if (!u) return '–';
    const d = new Date(u * 1000);
    return Number.isNaN(d.getTime()) ? '–' : d.toLocaleString();
  };

  async function reserveLease(l: Lease) {
    if (!l.mac) return;
    busyMac = l.mac;
    error = null;
    notice = '';
    try {
      await api.putDhcpReservation(l.mac, {
        mac: l.mac,
        ip: l.ip,
        hostname: privacyLevel === 0 && l.hostname ? l.hostname : undefined,
      });
      notice = `Reserved ${l.ip} for ${l.mac}.`;
      onchanged?.();
    } catch (e) {
      error = e;
    } finally {
      busyMac = null;
    }
  }

  async function releaseLease(mac: string) {
    busyMac = mac;
    error = null;
    notice = '';
    try {
      const r = await api.dhcpReleaseLease(mac);
      confirmRelease = null;
      notice = `Released ${r.addresses.join(', ')} for ${r.mac}. The next renewal will receive DHCPNAK.`;
      onchanged?.();
    } catch (e) {
      error = e;
    } finally {
      busyMac = null;
    }
  }
</script>

<section class="dhcp-stack" data-testid="dhcp-leases-tab">
  <div class="dhcp-bar">
    <div>
      <h2>Leases<HelpButton id="dhcp-leases" /></h2>
      <p class="muted small">
        Addresses held in WrenDNS's own DHCP lease store.
        {#if privacyLevel === 1}
          Host names are hashed with the cluster privacy key at privacy level 1.
        {:else if privacyLevel >= 2}
          Host names are not stored or shown at privacy level {privacyLevel}.
        {/if}
      </p>
    </div>
  </div>

  <ErrorNote {error} />
  {#if notice}
    <p class="notice ok small" role="status" data-testid="dhcp-lease-action-msg">{notice}</p>
  {/if}

  {#if countsOnly}
    <p class="notice small" data-testid="dhcp-leases-counts-only">
      Privacy level {privacyLevel} hides per-lease rows from non-administrators. Active leases across
      configured pools: <strong class="mono">{activeCount}</strong>.
    </p>
  {:else if ownLeases.length === 0}
    <p class="muted small" data-testid="dhcp-leases-empty">No DHCP leases recorded yet.</p>
  {:else}
    <div class="table-wrap">
      <table data-testid="dhcp-leases-table">
        <thead>
          <tr>
            <th>MAC</th>
            <th>Address</th>
            {#if privacyLevel < 2}<th>Name</th>{/if}
            <th>Client</th>
            <th>Node</th>
            <th>State</th>
            <th>Ends</th>
            <th>Reserved</th>
            {#if admin}<th>Actions</th>{/if}
          </tr>
        </thead>
        <tbody>
          {#each ownLeases as l (l.ip + ':' + l.mac)}
            {@const busy = busyMac === l.mac}
            <tr data-testid="dhcp-lease-row">
              <td class="mono">{l.mac || '–'}</td>
              <td class="mono">{l.ip}</td>
              {#if privacyLevel < 2}
                <td class="mono" data-testid="dhcp-lease-hostname">{l.hostname ?? '–'}</td>
              {/if}
              <td>{l.clientName ?? '–'}</td>
              <td class="mono">{l.node ?? '–'}</td>
              <td><span class="badge" data-testid="dhcp-lease-state">{l.state ?? 'active'}</span></td>
              <td class="mono small">{fmtEnd(l.expiresUnixSeconds)}</td>
              <td>
                {#if l.reserved}
                  <span class="badge info" data-testid="dhcp-lease-reserved">reserved</span>
                {:else}
                  <span class="muted">–</span>
                {/if}
              </td>
              {#if admin}
                <td>
                  {#if l.mac}
                    <div class="row">
                      {#if !l.reserved}
                        <button
                          type="button"
                          disabled={busy}
                          data-testid="dhcp-lease-reserve"
                          onclick={() => void reserveLease(l)}
                        >
                          Reserve
                        </button>
                      {/if}
                      {#if l.state !== 'reset' && l.state !== 'abandoned'}
                        {#if confirmRelease === l.mac}
                          <button
                            type="button"
                            class="danger"
                            disabled={busy}
                            data-testid="dhcp-lease-release-confirm"
                            onclick={() => void releaseLease(l.mac)}
                          >
                            Confirm release
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onclick={() => (confirmRelease = null)}
                          >
                            Cancel
                          </button>
                        {:else}
                          <button
                            type="button"
                            disabled={busy}
                            data-testid="dhcp-lease-release"
                            onclick={() => (confirmRelease = l.mac)}
                          >
                            Release
                          </button>
                        {/if}
                      {/if}
                    </div>
                  {:else}
                    <span class="muted">–</span>
                  {/if}
                </td>
              {/if}
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</section>
