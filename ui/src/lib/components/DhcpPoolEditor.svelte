<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: OPS-008, OPS-905, CLU-903 (T51.3 stage 1, ADR-1132) — DHCP pool editor drawer: creates or
  // updates a [[dhcp.pool]] through PUT /api/v1/dhcp/pools/{name} with a dry-run Check before Apply.
  import { api, type S } from '../api';
  import Drawer from './Drawer.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  type PoolEntry = S['DhcpPoolEntry'];

  let {
    entry,
    onclose,
    onsaved,
  }: {
    entry: PoolEntry | null;
    onclose: () => void;
    onsaved: () => Promise<void> | void;
  } = $props();

  const isNew = $derived(entry === null);

  let name = $state('');
  let network = $state('');
  let rangeStart = $state('');
  let rangeEnd = $state('');
  let router = $state('');
  let dns = $state('');
  let domain = $state('');
  let search = $state('');
  let ntp = $state('');
  let leaseTime = $state<string | number>('86400');
  let t1 = $state<string | number | null>('');
  let t2 = $state<string | number | null>('');
  let mclt = $state<string | number>('900');
  let listenOnlyMin = $state<string | number>('600');
  let exclusions = $state('');

  let initializedFor = $state<string | null>(null);
  $effect(() => {
    const key = entry ? `edit:${entry.pool.name ?? ''}` : 'new';
    if (initializedFor === key) return;
    initializedFor = key;
    if (entry) {
      const p = entry.pool;
      name = p.name ?? '';
      network = p.network;
      rangeStart = p.range_start;
      rangeEnd = p.range_end;
      router = p.router ?? '';
      dns = (p.dns ?? []).join(', ');
      domain = p.domain ?? '';
      search = (p.search ?? []).join(', ');
      ntp = (p.ntp ?? []).join(', ');
      leaseTime = String(p.lease_time_secs ?? 86400);
      t1 = p.t1_secs != null ? String(p.t1_secs) : '';
      t2 = p.t2_secs != null ? String(p.t2_secs) : '';
      mclt = String(p.mclt_secs ?? 900);
      listenOnlyMin = String(p.listen_only_min_secs ?? 600);
      exclusions = (p.exclusions ?? []).join('\n');
    } else {
      name = '';
      network = '';
      rangeStart = '';
      rangeEnd = '';
      router = '';
      dns = '';
      domain = '';
      search = '';
      ntp = '';
      leaseTime = '86400';
      t1 = '';
      t2 = '';
      mclt = '900';
      listenOnlyMin = '600';
      exclusions = '';
    }
    preview = null;
    previewedWith = null;
    formError = null;
  });

  let preview = $state<S['ConfigChange'] | null>(null);
  let previewedWith = $state<string | null>(null);
  let formError = $state<unknown>(null);
  let busy = $state(false);

  const splitList = (raw: string): string[] =>
    raw
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);

  const optNum = (raw: string | number | null | undefined): number | null => {
    if (raw === null || raw === undefined) return null;
    if (typeof raw === 'number') return Number.isFinite(raw) ? Math.trunc(raw) : null;
    const trimmed = raw.trim();
    if (!trimmed) return null;
    const n = Number(trimmed);
    return Number.isFinite(n) ? Math.trunc(n) : null;
  };

  function buildBody(): S['DhcpPoolBody'] {
    const body: S['DhcpPoolBody'] = {
      name: name.trim().toLowerCase(),
      network: network.trim(),
      range_start: rangeStart.trim(),
      range_end: rangeEnd.trim(),
      router: router.trim() || null,
      dns: splitList(dns),
      domain: domain.trim() || null,
      search: splitList(search),
      ntp: splitList(ntp),
      lease_time_secs: optNum(leaseTime),
      t1_secs: optNum(t1),
      t2_secs: optNum(t2),
      mclt_secs: optNum(mclt),
      exclusions: splitList(exclusions),
      listen_only_min_secs: optNum(listenOnlyMin),
    };
    return body;
  }

  const snapshot = () =>
    JSON.stringify([
      name,
      network,
      rangeStart,
      rangeEnd,
      router,
      dns,
      domain,
      search,
      ntp,
      leaseTime,
      t1,
      t2,
      mclt,
      listenOnlyMin,
      exclusions,
    ]);
  const previewCurrent = $derived(preview !== null && previewedWith === snapshot());

  async function submit(dryRun: boolean) {
    const slug = name.trim().toLowerCase();
    if (!slug) {
      formError = new Error('Enter a pool name (lowercase letters, digits and hyphens).');
      return;
    }
    busy = true;
    formError = null;
    const checked = snapshot();
    try {
      const res = await api.putDhcpPool(slug, buildBody(), dryRun);
      if (dryRun) {
        preview = res;
        previewedWith = checked;
      } else {
        preview = null;
        previewedWith = null;
        await onsaved();
        onclose();
      }
    } catch (e) {
      if (dryRun) {
        preview = null;
        previewedWith = null;
      }
      formError = e;
    } finally {
      busy = false;
    }
  }
</script>

<Drawer title={isNew ? 'Add DHCP pool' : `Edit DHCP pool ${entry?.pool.name ?? ''}`} {onclose}>
  <div class="editor-head">
    <p class="muted small">
      Configure the subnet, dynamic range, options and timers. Run Check to validate before Apply.
      <HelpButton id="dhcp-pool-editor" />
    </p>
  </div>

  <ErrorNote error={formError} />

  {#if entry && (entry.pool.previous_lease_time_secs || entry.pool.previous_mclt_secs)}
    <p class="notice small" data-testid="dhcp-pool-previous-note">
      Recorded previous values kept for existing leases:
      {#if entry.pool.previous_lease_time_secs}
        lease time {entry.pool.previous_lease_time_secs} s
      {/if}
      {#if entry.pool.previous_lease_time_secs && entry.pool.previous_mclt_secs}
        ,
      {/if}
      {#if entry.pool.previous_mclt_secs}
        MCLT {entry.pool.previous_mclt_secs} s
      {/if}
      .
    </p>
  {/if}

  <form
    class="pool-form"
    data-testid="dhcp-pool-form"
    onsubmit={(e) => {
      e.preventDefault();
      void submit(true);
    }}
  >
    <div class="grid2">
      <label class="field">
        <span>Pool name</span>
        <input
          type="text"
          bind:value={name}
          readonly={!isNew}
          required
          placeholder="lan"
        />
      </label>
      <label class="field">
        <span>Network CIDR</span>
        <input type="text" bind:value={network} required placeholder="192.0.2.0/24" />
      </label>
    </div>

    <div class="grid2">
      <label class="field">
        <span>Range start</span>
        <input type="text" bind:value={rangeStart} required placeholder="192.0.2.100" />
      </label>
      <label class="field">
        <span>Range end</span>
        <input type="text" bind:value={rangeEnd} required placeholder="192.0.2.199" />
      </label>
    </div>

    <div class="grid2">
      <label class="field">
        <span>Router (option 3)</span>
        <input type="text" bind:value={router} placeholder="192.0.2.1" />
      </label>
      <label class="field">
        <span>Domain (option 15)</span>
        <input type="text" bind:value={domain} placeholder="home.arpa" />
      </label>
    </div>

    <label class="field">
      <span>DNS servers (option 6, comma-separated; blank uses serving nodes)</span>
      <input type="text" bind:value={dns} placeholder="192.0.2.2, 192.0.2.3" />
    </label>

    <div class="grid2">
      <label class="field">
        <span>Search domains (option 119)</span>
        <input type="text" bind:value={search} placeholder="home.arpa, lab.arpa" />
      </label>
      <label class="field">
        <span>NTP servers (option 42)</span>
        <input type="text" bind:value={ntp} placeholder="192.0.2.1" />
      </label>
    </div>

    <div class="grid2">
      <label class="field">
        <span>Lease time (seconds)</span>
        <input type="number" min="60" max="2592000" bind:value={leaseTime} required />
      </label>
      <label class="field">
        <span>MCLT (seconds)</span>
        <input type="number" min="300" max="86400" bind:value={mclt} required />
      </label>
    </div>

    <div class="grid3">
      <label class="field">
        <span>T1 renewal (seconds, optional)</span>
        <input type="number" min="1" bind:value={t1} placeholder="half lease" />
      </label>
      <label class="field">
        <span>T2 rebind (seconds, optional)</span>
        <input type="number" min="1" bind:value={t2} placeholder="7/8 lease" />
      </label>
      <label class="field">
        <span>Listen-only minimum (seconds)</span>
        <input type="number" min="600" max="86400" bind:value={listenOnlyMin} required />
      </label>
    </div>

    <label class="field">
      <span>Exclusions (one IP or start-end range per line)</span>
      <textarea rows="3" bind:value={exclusions} placeholder="192.0.2.110-192.0.2.120"></textarea>
    </label>

    {#if preview}
      <div class="notice small" data-testid="dhcp-pool-preview">
        <strong>Check passed.</strong>
        <div>{preview.impact}</div>
        {#if preview.warnings && preview.warnings.length > 0}
          <ul class="warn-list">
            {#each preview.warnings as w, i (i)}
              <li>{w}</li>
            {/each}
          </ul>
        {/if}
      </div>
    {/if}

    <div class="actions">
      <button type="submit" disabled={busy}>Check</button>
      <button
        type="button"
        class="primary"
        disabled={busy || !previewCurrent}
        onclick={() => void submit(false)}
      >
        Apply
      </button>
      <button type="button" disabled={busy} onclick={onclose}>Cancel</button>
    </div>
  </form>
</Drawer>

<style>
  .editor-head p {
    margin: 0;
  }
  .pool-form {
    display: grid;
    gap: var(--space-3);
  }
  .grid2 {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: var(--space-3);
  }
  .grid3 {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: var(--space-3);
  }
  .field {
    display: grid;
    gap: var(--space-1);
    font-size: var(--type-body-sm-size);
  }
  .field input,
  .field textarea {
    width: 100%;
  }
  .warn-list {
    margin: var(--space-2) 0 0;
    padding-left: var(--space-4);
  }
  .actions {
    display: flex;
    gap: var(--space-2);
    justify-content: flex-end;
    padding-top: var(--space-2);
    border-top: 1px solid var(--border);
  }
</style>
