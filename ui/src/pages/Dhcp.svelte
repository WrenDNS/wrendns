<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: OPS-008, OPS-905, CLU-903, DSC-919, API-902, ADR-907, ADR-102 (T51.3 stages 1–3, ADR-1132) —
  // the DHCP page: wait banner, pool cards, pool editor drawer, guarded switch-on & typed
  // safety-wait actions, Check now probe, Leases tab, Reservations tab + drawer, and Conflicts tab.
  import { api, type S } from '../lib/api';
  import { can } from '../lib/session.svelte';
  import { poll } from '../lib/poll';
  import Drawer from '../lib/components/Drawer.svelte';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import GuardedChange from '../lib/components/GuardedChange.svelte';
  import DhcpRestoreNote from '../lib/components/DhcpRestoreNote.svelte';
  import DhcpImpactPanel from '../lib/components/DhcpImpactPanel.svelte';
  import HelpButton from '../lib/components/HelpButton.svelte';

  type PoolEntry = S['DhcpPoolEntry'];
  type PoolStatus = S['DhcpPoolStatusInfo'];
  type ResEntry = S['DhcpReservationEntry'];
  type Lease = S['DhcpLease'];
  type Form = Record<string, string>;
  type Field = [string, string, string, string?, number?, number?, boolean?];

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
  const PG1: Field[] = [
    ['name', 'Pool name', 'lan', 'text', undefined, undefined, true],
    ['network', 'Network CIDR', '192.0.2.0/24', 'text', undefined, undefined, true],
    ['rangeStart', 'Range start', '192.0.2.100', 'text', undefined, undefined, true],
    ['rangeEnd', 'Range end', '192.0.2.199', 'text', undefined, undefined, true],
    ['router', 'Router (option 3)', '192.0.2.1'],
    ['domain', 'Domain (option 15)', 'home.arpa'],
  ];
  const PG2: Field[] = [
    ['search', 'Search domains (option 119)', 'home.arpa, lab.arpa'],
    ['ntp', 'NTP servers (option 42)', '192.0.2.1'],
    ['leaseTime', 'Lease time (seconds)', '', 'number', 60, 2592000, true],
    ['mclt', 'MCLT (seconds)', '', 'number', 300, 86400, true],
  ];
  const PG3: Field[] = [
    ['t1', 'T1 renewal (seconds, optional)', 'half lease', 'number', 1],
    ['t2', 'T2 rebind (seconds, optional)', '7/8 lease', 'number', 1],
    ['listenOnlyMin', 'Listen-only minimum (seconds)', '', 'number', 600, 86400, true],
  ];
  const RFIELDS: [string, string, string, boolean?][] = [
    ['mac', 'MAC address', 'aa:bb:cc:dd:ee:01', true],
    ['ip', 'IPv4 address', '192.0.2.50', true],
    ['hostname', 'Host name (option 12, optional)', 'printer'],
  ];

  let pools = $state<S['DhcpPoolList'] | null>(null);
  let reservations = $state<S['DhcpReservationList'] | null>(null);
  let status = $state<S['DhcpStatusResponse'] | null>(null);
  let observations = $state<S['DhcpObservationsResponse'] | null>(null);
  let leases = $state<Lease[]>([]);
  let error = $state<unknown>(null);
  let tab = $state<'pools' | 'leases' | 'reservations' | 'conflicts'>('pools');

  let drawer = $state<'pool' | 'res' | null>(null);
  let editingPool = $state<PoolEntry | null>(null);
  let editingRes = $state<ResEntry | null>(null);
  let f = $state<Form>({});
  let clients = $state<{ id: string; name: string }[]>([]);
  let preview = $state<S['ConfigChange'] | null>(null);
  let previewedWith = $state<string | null>(null);
  let formError = $state<unknown>(null);

  let confirmDel = $state<string | null>(null);
  let actionErr = $state<unknown>(null);
  let actionMsg = $state('');
  let busy = $state(false);
  let checkResult = $state<S['DhcpCheckResponse'] | null>(null);
  let v6Check = $state<string[] | null>(null);

  const admin = $derived(can('admin'));
  const priv = $derived(status?.privacyLevel ?? 0);
  const poolStatuses = $derived(status?.pools ?? []);
  const statusByPool = $derived(new Map(poolStatuses.map((p) => [p.pool, p] as const)));
  const waitingPools = $derived(poolStatuses.filter((p) => p.wait != null));
  const waitingWl = $derived(poolStatuses.filter((p) => p.wait?.kind === 'Wl'));
  const anyServing = $derived(poolStatuses.some((p) => p.state === 'serving'));
  const ownLeases = $derived(leases.filter((l) => l.source === 'dhcp'));
  const activeLeaseCount = $derived(poolStatuses.reduce((sum, p) => sum + p.active, 0));
  const renewedWlTotal = $derived(waitingWl.reduce((sum, p) => sum + p.renewedInWait, 0));
  const seenAddresses = $derived(
    [
      ...new Set([
        ...(observations?.claims ?? []).map((c) => c.ip),
        ...(observations?.conflicts ?? []).map((c) => c.ip),
      ]),
    ].sort(),
  );
  const conflictBadgeCount = $derived(
    (observations?.serversCount ?? 0) +
      (observations?.conflictsCount ?? 0) +
      (observations?.routerOverlaps?.length ?? 0),
  );
  const snapshot = () => JSON.stringify(f);
  const previewCurrent = $derived(preview !== null && previewedWith === snapshot());

  const splitList = (raw: string): string[] => raw.split(/[\s,]+/).filter(Boolean);
  const optNum = (raw: string): number | null => {
    const t = (raw ?? '').trim();
    if (!t) return null;
    const n = Number(t);
    return Number.isFinite(n) ? Math.trunc(n) : null;
  };
  const fmtDur = (s: number, zero = '0s') =>
    s <= 0
      ? zero
      : s >= 3600
        ? `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`
        : s >= 60
          ? `${Math.floor(s / 60)}m ${s % 60}s`
          : `${s}s`;
  const ago = (s: number) =>
    s < 60
      ? `${s}s ago`
      : s < 3600
        ? `${Math.floor(s / 60)}m ago`
        : `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m ago`;
  const fmtEnd = (u: number) => {
    if (!u) return '–';
    const d = new Date(u * 1000);
    return Number.isNaN(d.getTime()) ? '–' : d.toLocaleString();
  };

  function poolRows(entry: PoolEntry, st: PoolStatus | null): [string, string, string?][] {
    const p = entry.pool;
    const out: [string, string, string?][] = [['Range', `${p.range_start} – ${p.range_end}`]];
    if (st) {
      out.push(['Use', `${st.active} / ${st.total}`, 'dhcp-pool-usage']);
      if (st.activeNode) out.push(['Active node', st.activeNode, 'dhcp-pool-active-node']);
      if (st.wait) out.push([`Wait (${st.wait.kind})`, `${st.wait.cause} — ends in ${fmtDur(st.wait.endsInSecs)}`, 'dhcp-pool-wait']);
      out.push(['Asked unanswered', String(st.askedUnanswered), 'dhcp-pool-unanswered']);
      out.push(['Renewed in wait', String(st.renewedInWait), 'dhcp-pool-renewed']);
      if (st.serversSeen?.length) out.push(['Other servers seen', st.serversSeen.map((s) => s.addr).join(', '), 'dhcp-pool-servers']);
      if (st.conflicts > 0) out.push(['Conflicts', String(st.conflicts), 'dhcp-pool-conflicts']);
    }
    const prevL = p.previous_lease_time_secs ? ` (prev ${p.previous_lease_time_secs} s)` : '';
    const prevM = p.previous_mclt_secs ? ` (prev ${p.previous_mclt_secs} s)` : '';
    out.push(['Lease time', `${p.lease_time_secs ?? 86400} s${prevL}`], ['MCLT', `${p.mclt_secs ?? 900} s${prevM}`]);
    if (p.router) out.push(['Router', p.router]);
    if (p.domain) out.push(['Domain', p.domain]);
    if (p.dns?.length) out.push(['DNS', p.dns.join(', ')]);
    if (p.exclusions?.length) out.push(['Exclusions', p.exclusions.join(', ')]);
    if (p.relay_agents?.length) out.push(['Relay agents', p.relay_agents.join(', '), 'dhcp-pool-relay-agents-row']);
    if (p.boot?.length) out.push(['Network boot', p.boot.map((b) => `${b.client}: ${bootText(b)}`).join('; '), 'dhcp-pool-boot-row']);
    if (p.vendor?.length) out.push(['Vendor options', p.vendor.map((v) => v.class).join(', '), 'dhcp-pool-vendor-row']);
    return out;
  }

  // OPS-906: one input per boot client type, "server file" or a URL.
  const BOOT: [string, string, string][] = [
    ['bios', 'BIOS PXE', '192.0.2.20 undionly.kpxe'],
    ['uefi-x64', 'UEFI PXE, x64', '192.0.2.20 ipxe.efi'],
    ['uefi-arm64', 'UEFI PXE, ARM64', '192.0.2.20 arm64.efi'],
    ['uefi-x86', 'UEFI PXE, 32-bit', '192.0.2.20 ia32.efi'],
    ['http-x64', 'UEFI HTTP boot, x64', 'http://192.0.2.20/ipxe.efi'],
    ['http-arm64', 'UEFI HTTP boot, ARM64', 'http://192.0.2.20/arm64.efi'],
    ['ipxe', 'iPXE', 'http://192.0.2.20/menu.ipxe'],
  ];
  type Boot = NonNullable<PoolEntry['pool']['boot']>[number];
  const bootText = (b?: Boot) => (b ? (b.url ?? `${b.server ?? ''} ${b.file ?? ''}`.trim()) : '');
  const bootEntries = (): Boot[] =>
    BOOT.flatMap(([client]): Boot[] => {
      const v = f[`boot-${client}`]?.trim();
      if (!v) return [];
      if (v.includes('://')) return [{ client, url: v }];
      const [server, ...file] = v.split(/\s+/);
      return [{ client, server, file: file.join(' ') || null }];
    });

  // OPS-907: vendor entries as numbered rows of the form; a row without any text is no entry.
  type Vendor = NonNullable<PoolEntry['pool']['vendor']>[number];
  type Sub = NonNullable<Vendor['sub_options']>[number];
  const VENDOR: [string, string, string][] = [
    ['class', 'Vendor class starts with (option 60)', 'ubnt'],
    ['controller', 'UniFi controller (option 43)', '192.0.2.30'],
    ['name', 'TFTP server name (option 66)', 'provision.example.com'],
    ['servers', 'TFTP servers (option 150)', '192.0.2.31, 192.0.2.32'],
  ];
  const vendorRows = $derived(Array.from({ length: Number(f.vendors ?? 0) }, (_, i) => i).filter((i) => !f[`v${i}-gone`]));
  function addVendor(cls = '') {
    const i = Number(f.vendors ?? 0);
    f[`v${i}-class`] = cls;
    f.vendors = String(i + 1);
  }
  const subText = (o: Sub) =>
    `${o.code} ${o.ipv4?.length ? `ipv4 ${o.ipv4.join(', ')}` : o.text != null ? `text ${o.text}` : o.u8 != null ? `u8 ${o.u8}` : o.u16 != null ? `u16 ${o.u16}` : `u32 ${o.u32}`}`;
  const vendorForm = (list: Vendor[]): Form =>
    Object.assign(
      { vendors: String(list.length) },
      ...list.map((v, i) => ({
        [`v${i}-class`]: v.class,
        [`v${i}-controller`]: v.controller ?? '',
        [`v${i}-name`]: v.tftp_name ?? '',
        [`v${i}-servers`]: (v.tftp_servers ?? []).join(', '),
        [`v${i}-subs`]: (v.sub_options ?? []).map(subText).join('\n'),
      })),
    );
  function subOption(line: string): Sub {
    const m = /^(\d+) +(ipv4|text|u8|u16|u32) +(.+)$/.exec(line.trim());
    if (!m) throw new Error(`Sub-option "${line.trim()}": write a code, a type (ipv4, text, u8, u16 or u32) and a value.`);
    const code = Number(m[1]);
    if (m[2] === 'ipv4') return { code, ipv4: splitList(m[3]) };
    if (m[2] === 'text') return { code, text: m[3] };
    return { code, [m[2]]: Number(m[3]) };
  }
  const vendorEntries = (): Vendor[] =>
    vendorRows.flatMap((i): Vendor[] => {
      const g = (k: string) => (f[`v${i}-${k}`] ?? '').trim();
      if (![...VENDOR.map(([k]) => k), 'subs'].some(g)) return [];
      return [
        {
          class: g('class'),
          controller: g('controller') || null,
          tftp_name: g('name') || null,
          tftp_servers: splitList(g('servers')),
          sub_options: g('subs').split('\n').filter((l) => l.trim()).map(subOption),
        },
      ];
    });

  // OPS-908
  const V6_STATE: Record<string, string> = { off: 'off on this node', listen_only: 'listen-only', answering: 'answering', standby: 'standby', bind_failed: 'cannot listen' };
  const V6_FLAG: Record<string, string> = {
    set: 'the router tells devices to ask for DHCPv6 settings',
    not_set: 'the router does not tell devices to ask for DHCPv6 settings',
    unknown: 'what the router tells devices is not known',
  };

  async function load() {
    try {
      const [p, r, st, obs, ls] = await Promise.all([
        api.dhcpPools(),
        api.dhcpReservations(),
        api.dhcpStatus().catch(() => null),
        api.dhcpObservations().catch(() => null),
        api.dhcpLeases().catch(() => ({ items: [] as Lease[] })),
      ]);
      pools = p;
      reservations = r;
      status = st;
      observations = obs;
      leases = ls.items ?? [];
      error = null;
    } catch (e) {
      error = e;
    }
  }

  $effect(() => poll(load, 15_000));

  function openPool(entry: PoolEntry | null) {
    const p = entry?.pool;
    editingPool = entry;
    f = {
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
      relayAgents: (p?.relay_agents ?? []).join(', '),
      ...Object.fromEntries(BOOT.map(([c]) => [`boot-${c}`, bootText(p?.boot?.find((b) => b.client === c))])),
      ...vendorForm(p?.vendor ?? []),
    };
    preview = previewedWith = formError = null;
    drawer = 'pool';
  }

  async function openRes(entry: ResEntry | null) {
    const r = entry?.reservation;
    editingRes = entry;
    f = { mac: r?.mac ?? '', ip: r?.ip ?? '', hostname: r?.hostname ?? '', client: r?.client ?? '', note: r?.note ?? '' };
    preview = previewedWith = formError = null;
    drawer = 'res';
    try {
      const res = await api.clients();
      clients = (res.items ?? []).filter((c) => typeof c.id === 'string' && c.id).map((c) => ({ id: c.id as string, name: c.name }));
    } catch {
      clients = [];
    }
  }

  async function submitDrawer(dryRun: boolean) {
    busy = true;
    formError = null;
    const checked = snapshot();
    try {
      let res: S['ConfigChange'];
      if (drawer === 'pool') {
        const slug = f.name.trim().toLowerCase();
        if (!slug) throw new Error('Enter a pool name.');
        res = await api.putDhcpPool(
          slug,
          {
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
            relay_agents: splitList(f.relayAgents),
            boot: bootEntries(),
            vendor: vendorEntries(),
          },
          dryRun,
        );
      } else {
        const key = f.mac.trim();
        if (!key) throw new Error('Enter a MAC address.');
        res = await api.putDhcpReservation(
          key,
          {
            mac: key,
            ip: f.ip.trim(),
            hostname: f.hostname.trim() || null,
            client: f.client.trim() || null,
            note: f.note.trim() || null,
          },
          dryRun,
        );
      }
      if (dryRun) {
        preview = res;
        previewedWith = checked;
      } else {
        drawer = null;
        await load();
      }
    } catch (e) {
      if (dryRun) preview = previewedWith = null;
      formError = e;
    } finally {
      busy = false;
    }
  }

  async function runAction(fn: () => Promise<string | void>) {
    busy = true;
    actionErr = null;
    actionMsg = '';
    try {
      const msg = await fn();
      if (msg) actionMsg = msg;
      confirmDel = null;
      await load();
    } catch (e) {
      actionErr = e;
    } finally {
      busy = false;
    }
  }
</script>

{#snippet obsTbl(tid: string, rid: string, cols: string[], rows: { k: string; cells: [string, string?][] }[])}
  <div class="table-wrap">
    <table data-testid={tid}>
      <thead><tr>{#each cols as c (c)}<th>{c}</th>{/each}</tr></thead>
      <tbody>
        {#each rows as r (r.k)}
          <tr data-testid={rid}>
            {#each r.cells as [val, cls], i (i)}
              {#if cls?.startsWith('badge')}<td><span class={cls}>{val}</span></td>{:else}<td class={cls ?? ''}>{val}</td>{/if}
            {/each}
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/snippet}

{#snippet pfield(spec: Field)}
  {@const [k, label, ph, type = 'text', min, max, req = false] = spec}
  <label class="field">
    <span>{label}</span>
    <input {type} {min} {max} required={req} readonly={k === 'name' && editingPool !== null} placeholder={ph} value={f[k]} oninput={(e) => (f[k] = e.currentTarget.value)} />
  </label>
{/snippet}

<div class="page" data-testid="dhcp-page">
  <h1>DHCP<HelpButton id="dhcp" /></h1>
  <ErrorNote {error} />

  {#if status?.bindError}
    <p class="notice warn small" role="status" data-testid="dhcp-bind-error-banner">
      DHCP listener is off: {status.bindError}. DNS service is unaffected.
    </p>
  {/if}

  {#if status?.servingRefusedReason}
    <p class="notice warn small" role="status" data-testid="dhcp-page-serving-refused">
      {status.servingRefusedReason}
    </p>
  {/if}

  {#if waitingPools.length}
    <section class="notice warn" role="status" data-testid="dhcp-wait-banner">
      <div class="row"><strong>DHCP safety wait active</strong><HelpButton id="dhcp-wait-banner" /></div>
      <ul class="small">
        {#each waitingPools as p (p.pool)}
          {@const w = p.wait!}
          <li data-testid="dhcp-wait-item">
            <span class="mono">{p.pool}</span> — <span class="badge warn">{w.kind}</span>
            <span>{w.cause}</span>, ends in <strong class="mono">{fmtDur(w.endsInSecs, 'ending now')}</strong>
            <span class="muted">({p.askedUnanswered} asked unanswered, {p.renewedInWait} renewed in wait)</span>
          </li>
        {/each}
      </ul>
    </section>
  {/if}

  <p class="notice small" role="status" data-testid="dhcp-stage1-note">
    Pools start in listen-only mode on every start-up so WrenDNS can observe the LAN before serving.
    {#if pools}
      <code>[dhcp] enabled</code> is {pools.enabled ? 'on' : 'off'}{pools.switchesSetByFile ? ' (set by file)' : ''}.
    {/if}
  </p>

  <div class="seg" role="tablist" aria-label="DHCP sections">
    {#each [
      ['pools', `Pools (${pools?.items.length ?? 0})`],
      ['leases', `Leases (${priv >= 2 && !admin ? activeLeaseCount : ownLeases.length})`],
      ['reservations', `Reservations (${reservations?.items.length ?? 0})`],
      ['conflicts', `Conflicts and other servers (${conflictBadgeCount})`],
    ] as [id, label] (id)}
      <button type="button" role="tab" aria-selected={tab === id} data-testid={`dhcp-tab-${id}`} onclick={() => { tab = id as typeof tab; actionErr = null; actionMsg = ''; }}>
        {label}
      </button>
    {/each}
  </div>

  <ErrorNote error={actionErr} />

  {#if tab === 'pools'}
    <section class="page" data-testid="dhcp-pools-tab">
      <div class="row">
        <div>
          <h2>Address pools</h2>
          <p class="muted small">Each pool defines one IPv4 subnet range and its options. Configuration files win.</p>
        </div>
        <span class="spacer"></span>
        {#if admin}<button type="button" class="primary" data-testid="dhcp-add-pool" onclick={() => openPool(null)}>Add pool</button>{/if}
      </div>

      {#if !pools?.items.length}
        <p class="muted small">No DHCP pools configured yet.</p>
      {:else}
        <div class="grid-2">
          {#each pools.items as entry (entry.pool.name)}
            {@const pname = entry.pool.name ?? ''}
            {@const st = statusByPool.get(pname) ?? null}
            <article class="card" data-testid="dhcp-pool-card">
              <div class="card-head">
                <div><h3 class="mono">{pname}</h3><div class="muted small mono">{entry.pool.network}</div></div>
                <div class="row">
                  <span class="badge {STATE_CLASS[st?.state ?? ''] ?? ''}" data-testid="dhcp-pool-state">{STATE_LABEL[st?.state ?? ''] ?? 'off'}</span>
                  <span class="badge" data-testid={entry.setByFile ? 'dhcp-pool-set-by-file' : undefined}>{entry.setByFile ? 'set by file' : 'API'}</span>
                </div>
              </div>
              {#if st?.heldBack}<p class="notice small" data-testid="dhcp-pool-held-back">Serving held back: {HELD_BACK[st.heldBack] ?? st.heldBack}</p>{/if}
              {#if st?.unifiUnreadable}<p class="notice warn small" data-testid="dhcp-pool-unifi-unreadable">A configured UniFi gateway could not be read; router DHCP overlap could not be verified.</p>{/if}
              <table class="compact small">
                <tbody>
                  {#each poolRows(entry, st) as [k, v, tid] (k)}
                    <tr><td class="muted">{k}</td><td class="mono num" data-testid={tid}>{v}</td></tr>
                  {/each}
                </tbody>
              </table>
              {#if admin}
                <div class="row">
                  {#if entry.setByFile}
                    <span class="muted small">Defined in configuration files (read-only here).</span>
                  {:else if confirmDel === `p:${pname}`}
                    <button type="button" class="danger" disabled={busy} onclick={() => void runAction(() => api.deleteDhcpPool(pname).then(() => undefined))}>Confirm delete</button>
                    <button type="button" disabled={busy} onclick={() => (confirmDel = null)}>Cancel</button>
                  {:else}
                    <button type="button" onclick={() => openPool(entry)}>Edit</button>
                    <button type="button" onclick={() => (confirmDel = `p:${pname}`)}>Delete</button>
                  {/if}
                </div>
              {/if}
            </article>
          {/each}
        </div>
      {/if}

      {#if admin}
        {@const enabled = pools?.enabled ?? false}
        {@const targetServe = !anyServing}
        <div class="grid-3" data-testid="dhcp-admin-controls">
          <article class="card" data-testid="dhcp-switch-on">
            <div class="card-head">
              <div>
                <h3>DHCP serving<HelpButton id="dhcp-serving" /></h3>
                <p class="muted small">{anyServing ? 'Serving DHCPv4 addresses. Switching off keeps leases.' : 'Pools stay listen-only until switched on.'}</p>
              </div>
              <span class="badge {anyServing ? 'ok' : 'info'}" data-testid="dhcp-serving-state">{anyServing ? 'serving' : 'listen-only'}</span>
            </div>
            <GuardedChange id="dhcp-serve" label={targetServe ? 'Switch DHCP serving on' : 'Switch DHCP serving off'} value={{ serve: targetServe }} startLabel={targetServe ? 'Switch DHCP serving on' : 'Switch DHCP serving off'} disabled={!enabled || !pools?.items.length} onDone={load} />
          </article>

          <article class="card" data-testid="dhcp-check-now">
            <div class="card-head">
              <div>
                <h3>Check for another DHCP server<HelpButton id="dhcp-check-now" /></h3>
                <p class="muted small">Sends one DHCPDISCOVER from port 68 with this node's probe MAC.</p>
              </div>
              <button type="button" disabled={!enabled || busy} data-testid="dhcp-check-now-btn" onclick={() => void runAction(async () => { checkResult = await api.dhcpCheckNow(); })}>
                {busy ? 'Checking…' : 'Check now'}
              </button>
            </div>
            {#if checkResult}
              <p class="notice {checkResult.servers.length ? 'warn' : 'ok'} small" role="status" data-testid="dhcp-check-now-result">
                {#if checkResult.servers.length}DHCP server(s) answered: <strong class="mono">{checkResult.servers.join(', ')}</strong>.{:else}No other DHCP server answered.{/if}
                Probe MAC: <span class="mono">{checkResult.probeMac}</span>.
              </p>
            {/if}
          </article>

          <article class="card" data-testid="dhcp-typed-actions">
            <h3>Safety wait actions</h3>
            <div data-testid="dhcp-action-restored">
              <h4>Lease store restored<HelpButton id="dhcp-store-restored" /></h4>
              <DhcpRestoreNote always testid="dhcp-restore-exception-pointer" />
              <GuardedChange id="dhcp-store-restored" label="Lease store restored" startLabel="Mark lease store restored" disabled={!enabled} onDone={load} />
            </div>
            {#if waitingWl.length}
              <div data-testid="dhcp-action-wait-end">
                <h4>End long wait (Wl) early<HelpButton id="dhcp-wait-end" /></h4>
                <p class="muted small">
                  Pools: <span class="mono">{waitingWl.map((p) => p.pool).join(', ')}</span>.
                  Renewed: <strong class="mono" data-testid="dhcp-wait-renewed-total">{renewedWlTotal}</strong>.
                </p>
                <p class="muted small" data-testid="dhcp-wait-seen-addresses">
                  Addresses seen during wait: {#if seenAddresses.length}<span class="mono">{seenAddresses.join(', ')}</span>{:else}none{/if}
                </p>
                <GuardedChange id="dhcp-wait-end" label="End long wait (Wl) early" startLabel="End long wait early" disabled={!enabled} onDone={load} />
              </div>
            {/if}
          </article>
        </div>
      {/if}
      {#if status?.serviceImpact}
        <section class="card">
          <DhcpImpactPanel impact={status.serviceImpact} testId="dhcp-page-service-impact" />
        </section>
      {/if}
      {#if status?.v6}
        {@const v6 = status.v6}
        <section class="card" data-testid="dhcp-v6-card">
          <h3>DHCPv6<HelpButton id="dhcp-v6" /> <span class="badge {v6.state === 'bind_failed' || v6.heldBack ? 'warn' : v6.state === 'answering' ? 'ok' : 'info'}" data-testid="dhcp-v6-state">{V6_STATE[v6.state] ?? v6.state}</span></h3>
          {#if v6.bindError}<p class="notice warn small">Port 547 could not be opened: {v6.bindError}. DNS and DHCPv4 are not affected.</p>{/if}
          {#if v6.heldBack}<p class="notice warn small" data-testid="dhcp-v6-held-back">Switched on, but nothing is answered: {v6.heldBack}.</p>{/if}
          {#if v6.state === 'answering'}<p class="muted small" data-testid="dhcp-v6-answered">{v6.answered} device question{v6.answered === 1 ? '' : 's'} answered with DNS settings. No device gets an address.</p>
          {:else if v6.state === 'standby'}<p class="muted small">Ready. The active node of the cluster answers.</p>{/if}
          {#if v6.serversSeenCount}
            <p class="notice warn small" data-testid="dhcp-v6-servers">
              {v6.serversSeenCount} other DHCPv6 server{v6.serversSeenCount === 1 ? '' : 's'} seen in the last 24 hours{v6.serversSeen.length ? ':' : '.'}
              {#each v6.serversSeen as s (s.identifier)}<br /><span class="mono">{s.identifier}</span>, {ago(s.lastSeenSecsAgo)}{/each}
            </p>
          {:else if v6.state === 'listen_only'}<p class="muted small">Listening for {fmtDur(v6.listenOnlySecs ?? 0)}. No other DHCPv6 server seen. Nothing is answered.</p>{/if}
          <ul class="small">
            {#each v6.links as l (l.name)}
              <li data-testid="dhcp-v6-link"><span class="mono">{l.name}</span>: {l.listening ? 'listening' : 'not listening'}; {V6_FLAG[l.routerFlag] ?? l.routerFlag}; {#if l.dns.length}devices get DNS <span class="mono">{l.dns.join(', ')}</span>{:else}no DNS server to give{/if}</li>
            {/each}
          </ul>
          {#if admin}
            <div class="card-head">
              <button type="button" disabled={busy || v6.state === 'off' || v6.state === 'bind_failed'} data-testid="dhcp-v6-check" onclick={() => void runAction(async () => { v6Check = (await api.dhcpV6CheckNow()).servers; await load(); })}>{busy ? 'Checking…' : 'Check for another DHCPv6 server'}</button>
            </div>
            {#if v6Check}
              <p class="notice {v6Check.length ? 'warn' : 'ok'} small" role="status" data-testid="dhcp-v6-check-result">{#if v6Check.length}DHCPv6 server(s) answered: <strong class="mono">{v6Check.join(', ')}</strong>.{:else}No other DHCPv6 server answered.{/if}</p>
            {/if}
            <GuardedChange id="dhcp-v6-serve" label={v6.serve ? 'Switch DHCPv6 answers off' : 'Switch DHCPv6 answers on'} value={{ serve: !v6.serve }} startLabel={v6.serve ? 'Switch DHCPv6 answers off' : 'Switch DHCPv6 answers on'} disabled={v6.state === 'off'} onDone={load} />
          {/if}
        </section>
      {/if}
    </section>
  {:else if tab === 'leases'}
    <section class="page" data-testid="dhcp-leases-tab">
      <div>
        <h2>Leases<HelpButton id="dhcp-leases" /></h2>
        <p class="muted small">
          Addresses held in WrenDNS's own DHCP lease store.
          {#if priv === 1}Host names are hashed at privacy level 1.{:else if priv >= 2}Host names are omitted at privacy level {priv}.{/if}
        </p>
      </div>
      {#if actionMsg}<p class="notice ok small" role="status" data-testid="dhcp-lease-action-msg">{actionMsg}</p>{/if}
      {#if priv >= 2 && !admin}
        <p class="notice small" data-testid="dhcp-leases-counts-only">
          Privacy level {priv} hides per-lease rows from non-administrators. Active leases: <strong class="mono">{activeLeaseCount}</strong>.
        </p>
      {:else if !ownLeases.length}
        <p class="muted small" data-testid="dhcp-leases-empty">No DHCP leases recorded yet.</p>
      {:else}
        <div class="table-wrap">
          <table data-testid="dhcp-leases-table">
            <thead>
              <tr><th>MAC</th><th>Address</th>{#if priv < 2}<th>Name</th>{/if}<th>Client</th><th>Node</th><th>State</th><th>Ends</th><th>Reserved</th>{#if admin}<th>Actions</th>{/if}</tr>
            </thead>
            <tbody>
              {#each ownLeases as l (l.ip + ':' + l.mac)}
                <tr data-testid="dhcp-lease-row">
                  <td class="mono">{l.mac || '–'}</td>
                  <td class="mono">{l.ip}</td>
                  {#if priv < 2}<td class="mono" data-testid="dhcp-lease-hostname">{l.hostname ?? '–'}</td>{/if}
                  <td>{l.clientName ?? '–'}</td>
                  <td class="mono">{l.node ?? '–'}</td>
                  <td><span class="badge" data-testid="dhcp-lease-state">{l.state ?? 'active'}</span></td>
                  <td class="mono small">{fmtEnd(l.expiresUnixSeconds)}</td>
                  <td>{#if l.reserved}<span class="badge info" data-testid="dhcp-lease-reserved">reserved</span>{:else}<span class="muted">–</span>{/if}</td>
                  {#if admin}
                    <td>
                      {#if l.mac}
                        <div class="row">
                          {#if !l.reserved}
                            <button type="button" disabled={busy} data-testid="dhcp-lease-reserve" onclick={() => void runAction(async () => { await api.putDhcpReservation(l.mac, { mac: l.mac, ip: l.ip, hostname: priv === 0 && l.hostname ? l.hostname : undefined }); return `Reserved ${l.ip} for ${l.mac}.`; })}>Reserve</button>
                          {/if}
                          {#if l.state !== 'reset' && l.state !== 'abandoned'}
                            {#if confirmDel === `rel:${l.mac}`}
                              <button type="button" class="danger" disabled={busy} data-testid="dhcp-lease-release-confirm" onclick={() => void runAction(async () => { const r = await api.dhcpReleaseLease(l.mac); return `Released ${r.addresses.join(', ')} for ${r.mac}. The next renewal will receive DHCPNAK.`; })}>Confirm release</button>
                              <button type="button" disabled={busy} onclick={() => (confirmDel = null)}>Cancel</button>
                            {:else}
                              <button type="button" disabled={busy} data-testid="dhcp-lease-release" onclick={() => (confirmDel = `rel:${l.mac}`)}>Release</button>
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
  {:else if tab === 'reservations'}
    {@const ritems = reservations?.items ?? []}
    <section class="page" data-testid="dhcp-reservations-tab">
      <div class="row">
        <div>
          <h2>Reservations<HelpButton id="dhcp-reservations" /></h2>
          <p class="muted small">Fixed IPv4 addresses by MAC. Linking a client never changes its group.</p>
        </div>
        <span class="spacer"></span>
        {#if admin}
          <button type="button" class="primary" data-testid="dhcp-add-reservation" disabled={!pools?.items.length} onclick={() => void openRes(null)}>Add reservation</button>
        {/if}
      </div>
      {#if !pools?.items.length && !ritems.length}
        <p class="muted small">Add at least one DHCP pool before creating reservations.</p>
      {:else if !ritems.length}
        <p class="muted small">No DHCP reservations configured yet.</p>
      {:else}
        <div class="table-wrap">
          <table data-testid="dhcp-reservations-table">
            <thead><tr><th>MAC</th><th>Address</th><th>Host name</th><th>Linked client</th><th>Note</th><th>Source</th>{#if admin}<th>Actions</th>{/if}</tr></thead>
            <tbody>
              {#each ritems as entry (entry.reservation.mac)}
                {@const m = entry.reservation.mac ?? ''}
                <tr data-testid="dhcp-reservation-row">
                  <td class="mono small">{m}</td>
                  <td class="mono small">{entry.reservation.ip}</td>
                  <td class="mono small">{entry.reservation.hostname ?? '—'}</td>
                  <td class="small">{entry.clientName ?? entry.reservation.client ?? '—'}</td>
                  <td class="small">{entry.reservation.note ?? '—'}</td>
                  <td class="small">{#if entry.setByFile}<span class="badge" data-testid="dhcp-reservation-set-by-file">set by file</span>{:else}API{/if}</td>
                  {#if admin}
                    <td class="row">
                      {#if entry.setByFile}
                        <span class="muted small">Read-only</span>
                      {:else if confirmDel === `r:${m}`}
                        <button type="button" class="danger" disabled={busy} onclick={() => void runAction(() => api.deleteDhcpReservation(m).then(() => undefined))}>Confirm delete</button>
                        <button type="button" disabled={busy} onclick={() => (confirmDel = null)}>Cancel</button>
                      {:else}
                        <button type="button" onclick={() => void openRes(entry)}>Edit</button>
                        <button type="button" onclick={() => (confirmDel = `r:${m}`)}>Delete</button>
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
  {:else}
    {@const serversSeen = observations?.serversSeen ?? []}
    {@const routerOverlaps = observations?.routerOverlaps ?? []}
    {@const conflicts = observations?.conflicts ?? []}
    {@const claims = observations?.claims ?? []}
    {@const wouldHaveDone = observations?.wouldHaveDone ?? []}
    <section class="page" data-testid="dhcp-conflicts-tab">
      <div>
        <h2>Conflicts and other servers<HelpButton id="dhcp-conflicts" /></h2>
        <p class="muted small">Passive port 67 observations: other DHCP servers, router overlaps, conflicts, and listen-only activity.</p>
      </div>
      {#if !observations}
        <p class="muted small">No observations loaded yet.</p>
      {:else}
        {#if observations.bindError}<p class="notice warn small" data-testid="dhcp-bind-error">Port 67 could not be bound: {observations.bindError}</p>{/if}
        {#if observations.rowsHidden}
          <p class="notice small" data-testid="dhcp-obs-rows-hidden">
            Privacy level {observations.privacyLevel} hides per-device rows from non-administrators.
            Summary: {observations.serversCount} other servers, {observations.conflictsCount} conflicts, {observations.claimsCount} claims.
          </p>
        {/if}
        <div class="card">
          <h3>Other DHCP servers seen ({observations.serversCount})</h3>
          {#if !serversSeen.length}<p class="muted small">No other DHCP server has been observed.</p>
          {:else}
            {@render obsTbl('dhcp-servers-table', 'dhcp-server-row', ['Pool', 'Server IP', 'Observations', 'Last seen'],
              serversSeen.map((s) => ({ k: `${s.pool}:${s.addr}`, cells: [[s.pool, 'mono'], [s.addr, 'mono'], [String(s.count), 'mono'], [ago(s.lastSeenSecsAgo), 'small muted']] })))}
          {/if}
        </div>
        {#if routerOverlaps.length}
          <div class="card">
            <h3>Router DHCP overlaps ({routerOverlaps.length})</h3>
            {@render obsTbl('dhcp-overlaps-table', 'dhcp-overlap-row', ['Pool', 'Router', 'Network', 'Router DHCP range'],
              routerOverlaps.map((o) => ({ k: `${o.pool}:${o.router}:${o.network}`, cells: [[o.pool, 'mono'], [o.router], [o.network], [`${o.rangeStart} – ${o.rangeEnd}`, 'mono']] })))}
          </div>
        {/if}
        {#if !observations.rowsHidden}
          <div class="card">
            <h3>Address conflicts ({observations.conflictsCount})</h3>
            {#if !conflicts.length}<p class="muted small">No address conflicts observed.</p>
            {:else}
              {@render obsTbl('dhcp-conflicts-table', 'dhcp-conflict-row', ['Pool', 'Address', 'Source', 'MAC', 'Last seen'],
                conflicts.map((c) => ({ k: `${c.pool}:${c.ip}:${c.source}`, cells: [[c.pool, 'mono'], [c.ip, 'mono'], [c.source, 'badge warn'], [c.mac ?? '–', 'mono'], [ago(c.lastSeenSecsAgo), 'small muted']] })))}
            {/if}
          </div>
          <div class="card">
            <h3>Client claims and listen-only activity ({observations.claimsCount})</h3>
            {#if !claims.length && !wouldHaveDone.length}
              <p class="muted small">No listen-only claims or requests recorded yet.</p>
            {:else}
              {#if claims.length}
                {@render obsTbl('dhcp-claims-table', 'dhcp-claim-row', ['Pool', 'Address', 'Client', 'Kind', 'Last seen'],
                  claims.map((cl) => ({ k: `${cl.pool}:${cl.ip}:${cl.client}`, cells: [[cl.pool, 'mono'], [cl.ip, 'mono'], [cl.client, 'mono'], [cl.kind, 'badge'], [ago(cl.lastSeenSecsAgo), 'small muted']] })))}
              {/if}
              {#if wouldHaveDone.length}
                <h4>What WrenDNS would have done</h4>
                {@render obsTbl('dhcp-would-have-table', 'dhcp-would-have-row', ['Pool', 'Client', 'Address', 'Action', 'Reason', 'When'],
                  wouldHaveDone.map((w, idx) => ({ k: String(idx), cells: [[w.pool, 'mono'], [w.client, 'mono'], [w.ip ?? '–', 'mono'], [w.action, 'mono'], [w.reason, 'small'], [ago(w.secsAgo), 'small muted']] })))}
              {/if}
            {/if}
          </div>
        {/if}
      {/if}
    </section>
  {/if}
</div>

{#if drawer}
  <Drawer
    title={drawer === 'pool'
      ? editingPool ? `Edit DHCP pool ${editingPool.pool.name ?? ''}` : 'Add DHCP pool'
      : editingRes ? `Edit reservation ${editingRes.reservation.mac ?? ''}` : 'Add DHCP reservation'}
    onclose={() => (drawer = null)}
  >
    {#if drawer === 'pool'}
      <p class="muted small">Configure subnet, range, options and timers. Run Check before Apply.<HelpButton id="dhcp-pool-editor" /></p>
      {#if editingPool && (editingPool.pool.previous_lease_time_secs || editingPool.pool.previous_mclt_secs)}
        <p class="notice small" data-testid="dhcp-pool-previous-note">
          Previous values kept: {[editingPool.pool.previous_lease_time_secs && `lease time ${editingPool.pool.previous_lease_time_secs} s`, editingPool.pool.previous_mclt_secs && `MCLT ${editingPool.pool.previous_mclt_secs} s`].filter(Boolean).join(', ')}.
        </p>
      {/if}
    {/if}
    <ErrorNote error={formError} />
    <form class="stack" data-testid={drawer === 'pool' ? 'dhcp-pool-form' : 'dhcp-reservation-form'} onsubmit={(e) => { e.preventDefault(); void submitDrawer(true); }}>
      {#if drawer === 'pool'}
        <div class="grid-2">{#each PG1 as s (s[0])}{@render pfield(s)}{/each}</div>
        {@render pfield(['dns', 'DNS servers (option 6, comma-separated; blank uses serving nodes)', '192.0.2.2, 192.0.2.3'])}
        <div class="grid-2">{#each PG2 as s (s[0])}{@render pfield(s)}{/each}</div>
        <div class="grid-3">{#each PG3 as s (s[0])}{@render pfield(s)}{/each}</div>
        <label class="field">
          <span>Exclusions (one IP or start-end range per line)</span>
          <textarea rows="3" value={f.exclusions} oninput={(e) => (f.exclusions = e.currentTarget.value)} placeholder="192.0.2.110-192.0.2.120"></textarea>
        </label>
        <label class="field">
          <span>Relay agents (optional IPv4 or CIDR, comma-separated; blank = direct LAN only)<HelpButton id="dhcp-relayed-pools" /></span>
          <input type="text" data-testid="dhcp-pool-relay-agents" value={f.relayAgents} oninput={(e) => (f.relayAgents = e.currentTarget.value)} placeholder="10.20.0.1, 10.20.1.0/24" />
        </label>
        <details data-testid="dhcp-pool-boot" open={!!editingPool?.pool.boot?.length}>
          <summary>Network boot (optional)</summary>
          <p class="muted small">A TFTP server and a file name, or a URL. Only devices that ask to boot from the network get it.<HelpButton id="dhcp-network-boot" /></p>
          {#each BOOT as [client, label, ph] (client)}
            {@render pfield([`boot-${client}`, label, ph])}
          {/each}
        </details>
        <details data-testid="dhcp-pool-vendor" open={vendorRows.length > 0}>
          <summary>Vendor options (optional)</summary>
          <p class="muted small">For access points, phones and other devices that name their vendor class. No other device gets them.<HelpButton id="dhcp-vendor-options" /></p>
          {#each vendorRows as i (i)}
            <fieldset data-testid="dhcp-vendor-entry">
              {#each VENDOR as [k, label, ph] (k)}{@render pfield([`v${i}-${k}`, label, ph])}{/each}
              <label class="field">
                <span>Other sub-options of option 43 (one per line: code, type, value)</span>
                <textarea rows="2" value={f[`v${i}-subs`] ?? ''} oninput={(e) => (f[`v${i}-subs`] = e.currentTarget.value)} placeholder="1 ipv4 192.0.2.31"></textarea>
              </label>
              <button type="button" onclick={() => (f[`v${i}-gone`] = '1')}>Remove entry</button>
            </fieldset>
          {/each}
          <div class="row">
            <button type="button" onclick={() => addVendor()}>Add vendor entry</button>
            <button type="button" onclick={() => addVendor('ubnt')}>Add UniFi controller</button>
          </div>
        </details>
      {:else}
        {#each RFIELDS as [k, label, ph, req] (k)}
          <label class="field">
            <span>{label}</span>
            <input type="text" required={req} readonly={k === 'mac' && editingRes !== null} placeholder={ph} value={f[k]} oninput={(e) => (f[k] = e.currentTarget.value)} />
          </label>
        {/each}
        <label class="field">
          <span>Linked client (optional)</span>
          <select value={f.client} onchange={(e) => (f.client = e.currentTarget.value)}>
            <option value="">None</option>
            {#each clients as c (c.id)}<option value={c.id}>{c.name} ({c.id})</option>{/each}
            {#if f.client && !clients.some((c) => c.id === f.client)}<option value={f.client}>{f.client}</option>{/if}
          </select>
        </label>
        <label class="field">
          <span>Note (optional, up to 128 characters)</span>
          <input type="text" maxlength={128} placeholder="Office printer" value={f.note} oninput={(e) => (f.note = e.currentTarget.value)} />
        </label>
      {/if}

      {#if preview}
        <div class="notice small" data-testid={drawer === 'pool' ? 'dhcp-pool-preview' : 'dhcp-reservation-preview'}>
          <strong>Check passed.</strong>
          <div>{preview.impact}</div>
          {#if preview.warnings?.length}<ul>{#each preview.warnings as w, i (i)}<li>{w}</li>{/each}</ul>{/if}
        </div>
      {/if}

      <div class="row">
        <span class="spacer"></span>
        <button type="submit" disabled={busy}>Check</button>
        <button type="button" class="primary" disabled={busy || !previewCurrent} onclick={() => void submitDrawer(false)}>Apply</button>
        <button type="button" disabled={busy} onclick={() => (drawer = null)}>Cancel</button>
      </div>
    </form>
  </Drawer>
{/if}
