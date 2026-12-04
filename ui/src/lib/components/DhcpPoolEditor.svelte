<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: OPS-008, OPS-905, CLU-903 (T51.3 stage 1, ADR-1132) — DHCP pool editor drawer: creates or
  // updates a [[dhcp.pool]] through PUT /api/v1/dhcp/pools/{name} with a dry-run Check before Apply.
  import { api, type S } from '../api';
  import Drawer from './Drawer.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  type PoolEntry = S['DhcpPoolEntry'];
  type Form = {
    name: string;
    network: string;
    rangeStart: string;
    rangeEnd: string;
    router: string;
    dns: string;
    domain: string;
    search: string;
    ntp: string;
    leaseTime: string | number;
    t1: string | number | null;
    t2: string | number | null;
    mclt: string | number;
    listenOnlyMin: string | number;
    exclusions: string;
  };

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

  function fromEntry(e: PoolEntry | null): Form {
    const p = e?.pool;
    return {
      name: p?.name ?? '',
      network: p?.network ?? '',
      rangeStart: p?.range_start ?? '',
      rangeEnd: p?.range_end ?? '',
      router: p?.router ?? '',
      dns: (p?.dns ?? []).join(', '),
      domain: p?.domain ?? '',
      search: (p?.search ?? []).join(', '),
      ntp: (p?.ntp ?? []).join(', '),
      leaseTime: String(p?.lease_time_secs ?? 86400),
      t1: p?.t1_secs != null ? String(p.t1_secs) : '',
      t2: p?.t2_secs != null ? String(p.t2_secs) : '',
      mclt: String(p?.mclt_secs ?? 900),
      listenOnlyMin: String(p?.listen_only_min_secs ?? 600),
      exclusions: (p?.exclusions ?? []).join('\n'),
    };
  }

  let f = $state<Form>(fromEntry(null));
  let initializedFor = $state<string | null>(null);
  let preview = $state<S['ConfigChange'] | null>(null);
  let previewedWith = $state<string | null>(null);
  let formError = $state<unknown>(null);
  let busy = $state(false);

  $effect(() => {
    const key = entry ? `edit:${entry.pool.name ?? ''}` : 'new';
    if (initializedFor === key) return;
    initializedFor = key;
    f = fromEntry(entry);
    preview = null;
    previewedWith = null;
    formError = null;
  });

  const splitList = (raw: string): string[] => raw.split(/[\s,]+/).filter(Boolean);
  const optNum = (raw: string | number | null | undefined): number | null => {
    if (raw == null || raw === '') return null;
    const n = typeof raw === 'number' ? raw : Number(raw.trim());
    return Number.isFinite(n) ? Math.trunc(n) : null;
  };

  const snapshot = () => JSON.stringify(f);
  const previewCurrent = $derived(preview !== null && previewedWith === snapshot());

  async function submit(dryRun: boolean) {
    const slug = f.name.trim().toLowerCase();
    if (!slug) {
      formError = new Error('Enter a pool name (lowercase letters, digits and hyphens).');
      return;
    }
    busy = true;
    formError = null;
    const checked = snapshot();
    try {
      const body: S['DhcpPoolBody'] = {
        name: slug,
        network: f.network.trim(),
        range_start: f.rangeStart.trim(),
        range_end: f.rangeEnd.trim(),
        router: f.router.trim() || null,
        dns: splitList(f.dns),
        domain: f.domain.trim() || null,
        search: splitList(f.search),
        ntp: splitList(f.ntp),
        lease_time_secs: optNum(f.leaseTime),
        t1_secs: optNum(f.t1),
        t2_secs: optNum(f.t2),
        mclt_secs: optNum(f.mclt),
        exclusions: splitList(f.exclusions),
        listen_only_min_secs: optNum(f.listenOnlyMin),
      };
      const res = await api.putDhcpPool(slug, body, dryRun);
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
  <p class="muted small">
    Configure subnet, dynamic range, options and timers. Run Check before Apply.
    <HelpButton id="dhcp-pool-editor" />
  </p>

  <ErrorNote error={formError} />

  {#if entry && (entry.pool.previous_lease_time_secs || entry.pool.previous_mclt_secs)}
    <p class="notice small" data-testid="dhcp-pool-previous-note">
      Previous values kept for existing leases:
      {[
        entry.pool.previous_lease_time_secs && `lease time ${entry.pool.previous_lease_time_secs} s`,
        entry.pool.previous_mclt_secs && `MCLT ${entry.pool.previous_mclt_secs} s`,
      ]
        .filter(Boolean)
        .join(', ')}.
    </p>
  {/if}

  <form
    class="dhcp-stack"
    data-testid="dhcp-pool-form"
    onsubmit={(e) => {
      e.preventDefault();
      void submit(true);
    }}
  >
    <div class="dhcp-grid2">
      <label class="dhcp-field">
        <span>Pool name</span>
        <input type="text" bind:value={f.name} readonly={!isNew} required placeholder="lan" />
      </label>
      <label class="dhcp-field">
        <span>Network CIDR</span>
        <input type="text" bind:value={f.network} required placeholder="192.0.2.0/24" />
      </label>
      <label class="dhcp-field">
        <span>Range start</span>
        <input type="text" bind:value={f.rangeStart} required placeholder="192.0.2.100" />
      </label>
      <label class="dhcp-field">
        <span>Range end</span>
        <input type="text" bind:value={f.rangeEnd} required placeholder="192.0.2.199" />
      </label>
      <label class="dhcp-field">
        <span>Router (option 3)</span>
        <input type="text" bind:value={f.router} placeholder="192.0.2.1" />
      </label>
      <label class="dhcp-field">
        <span>Domain (option 15)</span>
        <input type="text" bind:value={f.domain} placeholder="home.arpa" />
      </label>
    </div>

    <label class="dhcp-field">
      <span>DNS servers (option 6, comma-separated; blank uses serving nodes)</span>
      <input type="text" bind:value={f.dns} placeholder="192.0.2.2, 192.0.2.3" />
    </label>

    <div class="dhcp-grid2">
      <label class="dhcp-field">
        <span>Search domains (option 119)</span>
        <input type="text" bind:value={f.search} placeholder="home.arpa, lab.arpa" />
      </label>
      <label class="dhcp-field">
        <span>NTP servers (option 42)</span>
        <input type="text" bind:value={f.ntp} placeholder="192.0.2.1" />
      </label>
      <label class="dhcp-field">
        <span>Lease time (seconds)</span>
        <input type="number" min="60" max="2592000" bind:value={f.leaseTime} required />
      </label>
      <label class="dhcp-field">
        <span>MCLT (seconds)</span>
        <input type="number" min="300" max="86400" bind:value={f.mclt} required />
      </label>
    </div>

    <div class="dhcp-grid3">
      <label class="dhcp-field">
        <span>T1 renewal (seconds, optional)</span>
        <input type="number" min="1" bind:value={f.t1} placeholder="half lease" />
      </label>
      <label class="dhcp-field">
        <span>T2 rebind (seconds, optional)</span>
        <input type="number" min="1" bind:value={f.t2} placeholder="7/8 lease" />
      </label>
      <label class="dhcp-field">
        <span>Listen-only minimum (seconds)</span>
        <input type="number" min="600" max="86400" bind:value={f.listenOnlyMin} required />
      </label>
    </div>

    <label class="dhcp-field">
      <span>Exclusions (one IP or start-end range per line)</span>
      <textarea rows="3" bind:value={f.exclusions} placeholder="192.0.2.110-192.0.2.120"></textarea>
    </label>

    {#if preview}
      <div class="notice small" data-testid="dhcp-pool-preview">
        <strong>Check passed.</strong>
        <div>{preview.impact}</div>
        {#if preview.warnings && preview.warnings.length > 0}
          <ul class="dhcp-list">
            {#each preview.warnings as w, i (i)}<li>{w}</li>{/each}
          </ul>
        {/if}
      </div>
    {/if}

    <div class="dhcp-actions">
      <button type="submit" disabled={busy}>Check</button>
      <button type="button" class="primary" disabled={busy || !previewCurrent} onclick={() => void submit(false)}>
        Apply
      </button>
      <button type="button" disabled={busy} onclick={onclose}>Cancel</button>
    </div>
  </form>
</Drawer>
