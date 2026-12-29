<script lang="ts">
  // REQ: API-005, API-010 — configured devices and the clients seen in the last hour (60–65
  // minutes up to now, not the clock hour: ADR-158); name a device from either list.
  import { api, ApiError, type S } from '../lib/api';
  import { flockCss } from '../lib/flock';
  import { href, navigate, route } from '../lib/router.svelte';
  import { ago, num } from '../lib/format';
  import { can, canPerm, isCustomRole, permReason } from '../lib/session.svelte';
  import { isHashed } from '../lib/icons/brands.svelte';
  import { copyText as writeClipboard } from '../lib/theme';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import ClientChip from '../lib/components/ClientChip.svelte';
  import HelpButton from '../lib/components/HelpButton.svelte';
  import IdentityLine from '../lib/components/IdentityLine.svelte';
  import Tabs, { activeTab, type TabItem } from '../lib/components/Tabs.svelte';
  import TabPanel from '../lib/components/TabPanel.svelte';
  import Drawer from '../lib/components/Drawer.svelte';
  import { compareHref } from '../lib/compare-actions';
  import { assistantEntry, refreshAssistantEntry, startAssistantFrom } from '../lib/assistant-entry.svelte';
  import { cmdbCompanionOwns, cmdbHref } from '../lib/cmdb-target';
  import RhythmStrip from '../lib/components/RhythmStrip.svelte';
  import DeviceKeys from '../lib/components/DeviceKeys.svelte';
  import ConfigEditor, { type Field } from '../lib/components/ConfigEditor.svelte';
  import DeviceLinks from '../lib/components/DeviceLinks.svelte';
  import PolicyPanel from '../lib/components/PolicyPanel.svelte';
  import DeviceTimeline from '../lib/components/DeviceTimeline.svelte';
  import { groupFromText, loadWorkloads, workloadOf, workloads } from '../lib/workloads.svelte';
  import { mode } from '../lib/mode.svelte';
  import { loadLocations, locationOfAddress } from '../lib/locations.svelte';
  import LocationBadge from '../lib/components/LocationBadge.svelte';
  import LocationFilter from '../lib/components/LocationFilter.svelte';
  import IdentifySettingsCard from '../lib/components/IdentifySettingsCard.svelte';

  // REQ: DSC-918 (T31.24) — the registered, enabled CMDB companion (registry entry `cmdb`), if any.
  const cmdbCompanion = $derived(cmdbCompanionOwns());
  let configured = $state<S['ClientInfo'][]>([]);
  let groups = $state<S['GroupInfo'][]>([]);
  const groupColor = (n: string) => flockCss(groups, n);
  const fromText: Record<string, string> = {
    network: 'from its network',
    default: 'default: no network group matches',
  };
  let seen = $state<S['TopItem'][]>([]);
  // REQ: CLU-002 (ADR-158) — nodes that didn't answer (an older node doesn't know the
  // last-hour read): their clients aren't in the list, so say so.
  let seenMissing = $state<string[]>([]);
  // REQ: T8.2, T8.3, OPS-008 (T8.6, T51.5) — devices found by WrenDNS DHCP, routers' DHCP, or mDNS.
  let found = $state<S['DhcpLease'][]>([]);
  let dhcpStatus = $state<S['DhcpStatusResponse'] | null>(null);
  let reservations = $state<S['DhcpReservationEntry'][]>([]);
  const sourceText: Record<string, string> = { router: 'router', mdns: 'mDNS', dhcp: 'WrenDNS DHCP' };
  // REQ: DSC-925 (T44.0) — what last changed a device's name, in words.
  const originText: Record<string, string> = {
    admin_session: 'an administrator',
    operator: 'an operator',
    agent: 'an agent',
    api_token: 'an API token',
    basic: 'Basic credentials',
    import: 'an import',
    restore: 'a restore',
    config_file: 'the config file',
  };
  // A change time with origin `unknown` (a path that does not say who, such as the node's own
  // repair of stored names) shows the time alone; only a name with no time predates the record.
  const nameOriginLine = (c: S['ClientInfo']) => {
    const by = originText[c.nameOrigin ?? ''];
    if (c.nameChangedAt) return by ? `Name set ${ago(c.nameChangedAt)} by ${by}` : `Name set ${ago(c.nameChangedAt)}`;
    return by ? `Name set by ${by}` : 'Name set before WrenDNS recorded who sets names';
  };
  // REQ: T24.14 (API-012) — name the router that named the device ("udm", "home-assistant"),
  // not the bare word "router". Its type (UniFi, Home Assistant) comes from GET /api/v1/routers (T23.7).
  // REQ: API-012 (T24.14) — the router's type, from GET /api/v1/routers (T23.7), when it's known.
  let routerKinds = $state<Record<string, string>>({});
  const routerKindText: Record<string, string> = { unifi: 'UniFi', opnsense: 'OPNsense', home_assistant: 'Home Assistant' };
  const sourceLabel = (l: S['DhcpLease']) => {
    if (l.source === 'dhcp') return l.node ? `WrenDNS DHCP: ${l.node}` : 'WrenDNS DHCP';
    if (l.source !== 'router' || !l.router) return sourceText[l.source] ?? l.source;
    const k = routerKinds[l.router];
    return `router: ${l.router}${k ? ` (${routerKindText[k] ?? k})` : ''}`;
  };
  // REQ: DNS-023, DSC-919 (T24.14, T42.1) — copy a device's DNS name, ID, or config line; cleared after 1.5 s.
  let copied = $state<{ key: string; ok: boolean } | null>(null);
  let copyTimer: ReturnType<typeof setTimeout> | undefined;
  async function copyVal(key: string, text: string) {
    const ok = await writeClipboard(text);
    copied = { key, ok };
    clearTimeout(copyTimer);
    copyTimer = setTimeout(() => (copied = null), 1500);
  }
  const copyStatus = (key: string) => (copied?.key === key ? (copied.ok ? 'Copied' : 'Select to copy') : '');
  const idLine = (id: string) => `id = "${id}"`;
  const named = (ip: string) => configured.some((c) => c.match.includes(ip));
  // REQ: OBS-025 — what each device looks like, by address.
  let identities = $state<Record<string, S['DeviceIdentity']>>({});
  let error = $state<unknown>(null);
  const canEdit = $derived(can('operator'));
  const custom = $derived(isCustomRole());
  // REQ: API-004 (T36.3 AC 5) — custom role permissions & disabled reasons for devices.
  const canUpdateClient = $derived(canEdit || canPerm('clients', 'update'));
  const canRemoveClient = $derived(canEdit || canPerm('clients', 'remove'));
  const clientCreateReason = $derived(custom ? permReason('clients', 'create', 'devices') : null);
  const clientUpdateReason = $derived(custom ? permReason('clients', 'update', 'devices') : null);
  const clientRemoveReason = $derived(custom ? permReason('clients', 'remove', 'devices') : null);
  const RESOLVER_FIELDS: Field[] = [
    {
      key: 'resolvers',
      label: 'Addresses (one per line)',
      type: 'lines',
      placeholder: '192.168.1.1',
      helpTopic: 'device-links',
      help: 'The addresses your devices should use for DNS, as a linked computer is told them: at most 16, no names. Add your router here if it hands out its own address and forwards to WrenDNS. Empty: every node.',
    },
  ];
  const isAdmin = $derived(can('admin'));
  const dhcpEnabled = $derived(dhcpStatus?.enabled === true);
  const priv = $derived(dhcpStatus?.privacyLevel ?? 0);

  // REQ: OPS-008, DSC-919 (T51.5, ADR-1132) — own DHCPv4 leases and reservations on the Clients page.
  const normMac = (m: string | null | undefined) => (m ?? '').trim().toLowerCase();
  const validMac = (m: string | null | undefined) => /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/.test(normMac(m));
  const ownLeases = $derived(found.filter((l) => l.source === 'dhcp'));
  const isActiveLease = (l: S['DhcpLease']) => !l.offline && (!l.state || l.state === 'active');
  const activeLeaseForIp = (ip: string) => ownLeases.find((l) => l.ip === ip && isActiveLease(l));
  const reservationForIp = (ip: string) => reservations.find((r) => r.reservation.ip === ip);
  const reservationForClient = (c: S['ClientInfo']) =>
    reservations.find(
      (r) =>
        (c.id && r.reservation.client === c.id) ||
        c.match.some((m) => m === r.reservation.ip || normMac(m) === normMac(r.reservation.mac)),
    );
  const activeLeaseForClient = (c: S['ClientInfo']) =>
    ownLeases.find(
      (l) => isActiveLease(l) && c.match.some((m) => m === l.ip || (l.mac && normMac(m) === normMac(l.mac))),
    );
  let reserving = $state(false);
  let reserveStatus = $state<{ scope: string; text: string; ok: boolean } | null>(null);
  async function reserveAddress(
    scope: string,
    mac: string,
    ip: string,
    hostname?: string | null,
    clientId?: string | null,
  ) {
    const cleanMac = normMac(mac);
    reserving = true;
    reserveStatus = null;
    try {
      await api.putDhcpReservation(cleanMac, {
        mac: cleanMac,
        ip,
        hostname: priv === 0 && hostname && !isHashed(hostname) ? hostname : undefined,
        client: clientId || undefined,
      });
      reserveStatus = { scope, text: `Reserved ${ip} for ${cleanMac}.`, ok: true };
      load();
    } catch (e) {
      reserveStatus = { scope, text: e instanceof ApiError ? e.message : String(e), ok: false };
    } finally {
      reserving = false;
    }
  }

  let health = $state<S['DiscoveryHealthResponse'] | null>(null);

  function load() {
    api
      .clients()
      .then((c) => {
        configured = c.items;
        error = null;
      })
      .catch((e) => (error = e));
    api
      .top('clients', 100, undefined, undefined, undefined, 'rolling')
      .then((t) => {
        seen = t.items;
        seenMissing = t.missingNodes ?? [];
      })
      .catch(() => {});
    api
      .groups()
      .then((g) => (groups = g.items))
      .catch(() => {});
    api
      .dhcpLeases()
      .then((l) => (found = l.items))
      .catch(() => (found = []));
    api
      .dhcpStatus()
      .then((s) => (dhcpStatus = s))
      .catch(() => (dhcpStatus = null));
    api
      .dhcpReservations()
      .then((r) => (reservations = r.items))
      .catch(() => (reservations = []));
    api
      .routers()
      .then((r) => (routerKinds = Object.fromEntries(r.items.map((x) => [x.name, x.kind]))))
      .catch(() => (routerKinds = {}));
    api
      .identities()
      .then((r) => (identities = Object.fromEntries(r.items.map((i) => [i.client, i]))))
      .catch(() => (identities = {}));
    api
      .discoveryHealth()
      .then((h) => (health = h))
      .catch(() => (health = null));
    void loadWorkloads(true);
  }

  $effect(load);

  // REQ: CLU-014 — which servers each device used this week (Advanced view, a cluster): a lens,
  // never a finding; the help says what it can't tell.
  let affinity = $state<Record<string, S['AffinityRow']>>({});
  $effect(() => {
    if (mode.value !== 'advanced') return;
    api
      .affinity('7d')
      .then((p) => (affinity = Object.fromEntries(p.items.map((r) => [r.client, r]))))
      .catch(() => (affinity = {}));
  });
  // Only meaningful with more than one node answering.
  const showAffinity = $derived(
    mode.value === 'advanced' && new Set(Object.values(affinity).flatMap((r) => r.nodes.map((n) => n.node))).size > 1,
  );

  // REQ: FLT-017 — Kubernetes workloads (a tab only when there are any), by namespace.
  let namespace = $state('');
  const namespaces = $derived([...new Set(workloads.items.map((w) => w.namespace))].sort());
  const shownWorkloads = $derived(workloads.items.filter((w) => !namespace || w.namespace === namespace));
  const kindText: Record<string, string> = {
    deploy: 'Deployment',
    sts: 'StatefulSet',
    ds: 'DaemonSet',
    job: 'Job',
    cronjob: 'CronJob',
    rs: 'ReplicaSet',
    pod: 'Pod',
  };

  // REQ: API-005 (ADR-121) — one table per tab, each with its size.
  const tabs = $derived<TabItem[]>([
    { id: 'seen', label: 'Last hour', count: seen.length },
    { id: 'devices', label: 'Devices', count: configured.length },
    ...(workloads.items.length ? [{ id: 'workloads', label: 'Workloads', count: workloads.items.length }] : []),
    { id: 'discovered', label: 'Discovered', count: found.length },
  ]);
  const tab = $derived(activeTab(tabs));

  // REQ: DSC-914 (T36.10c) — each device's location (a badge) and a filter on all three lists. A device's
  // location is what the API composed for it; the filter hides the others.
  let locFilter = $state('');
  $effect(() => {
    void loadLocations();
  });
  const inLoc = (slug: string | null | undefined) => !locFilter || slug === locFilter;
  const shownSeen = $derived(seen.filter((c) => inLoc(locationOfAddress(c.key)?.slug)));
  const shownConfigured = $derived(configured.filter((c) => inLoc(c.location)));
  const shownFound = $derived(found.filter((l) => inLoc(locationOfAddress(l.ip)?.slug)));

  // REQ: OBS-031, OBS-034 — a device's drawer: its rhythm and its day. The address says which
  // (`#/clients?device=…&view=timeline`), so findings and the heatmap can link to it.
  const rhythmFor = $derived(route.params.get('device'));
  const drawerClient = $derived(
    rhythmFor ? configured.find((c) => c.name === rhythmFor || c.match.includes(rhythmFor)) : undefined,
  );
  const drawerRes = $derived(
    rhythmFor ? (drawerClient ? reservationForClient(drawerClient) : reservationForIp(rhythmFor)) : undefined,
  );
  const drawerLease = $derived(
    rhythmFor ? (drawerClient ? activeLeaseForClient(drawerClient) : activeLeaseForIp(rhythmFor)) : undefined,
  );
  const drawerTitle = $derived(
    rhythmFor
      ? (workloadOf(rhythmFor)?.name ??
          drawerClient?.name ??
          (priv < 2 && drawerLease?.hostname ? drawerLease.hostname : rhythmFor))
      : '',
  );
  // REQ: FLT-006, API-010 (T24.30) — `view=policy` is the device's Policy panel.
  const view = $derived((['timeline', 'policy', 'keys', 'links'] as const).find((v) => v === route.params.get('view')) ?? 'rhythm');
  let rhythm = $state<S['ClientRhythm'] | null>(null);
  let rhythmError = $state<unknown>(null);
  let askingAssistant = $state(false);
  let askAssistantError = $state<unknown>(null);
  async function askAboutDevice(ip: string) {
    askingAssistant = true;
    askAssistantError = null;
    try {
      await startAssistantFrom({ kind: 'device', client: ip });
    } catch (e) {
      askAssistantError = e;
    } finally {
      askingAssistant = false;
    }
  }
  function openDevice(ip: string, v: 'rhythm' | 'timeline' | 'policy' | 'keys' | 'links') {
    const params: Record<string, string> = { device: ip, view: v };
    const t = route.params.get('tab');
    if (t) params.tab = t;
    askAssistantError = null;
    void refreshAssistantEntry();
    navigate('/clients', params);
  }
  function closeDevice() {
    const t = route.params.get('tab');
    navigate('/clients', t ? { tab: t } : {});
  }
  $effect(() => {
    const ip = rhythmFor;
    if (!ip) return;
    void refreshAssistantEntry();
    if (view !== 'rhythm') return;
    rhythm = null;
    rhythmError = null;
    api
      .rhythm(ip)
      .then((r) => (rhythm = r))
      .catch((e) => (rhythmError = e));
  });

  // REQ: DSC-919 (T31.10a) — "Use this name": the CMDB hint's name copied into the configuration as a
  // rename by the person who clicks (the usual device write, audited); the device keeps everything else.
  // Review of T31.10a: the device is read again just before the write and the write carries that
  // read's version (If-Match), so a change made since this page loaded (its groups, matchers, kind
  // or pin) is never undone: the server refuses it (412) and the page says so.
  let hintStatus = $state<{ name: string; text: string; ok: boolean } | null>(null);
  async function useHintName(c: S['ClientInfo']) {
    const h = c.cmdbHint;
    if (!h || h.nameHidden) return;
    const stale = 'The device changed since this page loaded; nothing was renamed. Look again and retry.';
    try {
      const { device: d, etag } = await api.client(c.id ?? c.name);
      if (d.name !== c.name || d.cmdbHint?.name !== h.name || !etag) {
        hintStatus = { name: c.name, text: stale, ok: false };
        load();
        return;
      }
      await api.putClient(
        d.id ?? d.name,
        {
          name: h.name,
          match: d.match,
          groups: d.groups,
          kind: d.kind ?? undefined,
          location: d.locationPinned ? (d.location ?? undefined) : undefined,
        },
        false,
        undefined,
        etag,
      );
      hintStatus = { name: h.name, text: `Renamed to “${h.name}”.`, ok: true };
      load();
    } catch (e) {
      const text = e instanceof ApiError && e.status === 412 ? stale : e instanceof Error ? e.message : String(e);
      hintStatus = { name: c.name, text, ok: false };
      load();
    }
  }

  async function remove(name: string) {
    try {
      await api.deleteClient(name);
      load();
    } catch (e) {
      error = e;
    }
  }
</script>

<div class="page">
  <h1>Clients<HelpButton id="devices" /></h1>
  <ErrorNote {error} />
  {#if health?.enabled && health.privacy_level < 2}
    <p class="card small" data-testid="clients-health-strip">
      Wi-Fi health: <strong>{health.wifi_count}</strong> tracked · <strong>{health.weak_signal_count}</strong> weak · <strong>{health.roaming_wifi_count}</strong> roaming (24h)<HelpButton id="health-store" />
    </p>
  {/if}
  <Tabs {tabs} active={tab} label="Clients" />
  <LocationFilter bind:value={locFilter} />
  <TabPanel active={tab}>
  {#if tab === 'seen'}
    <section class="card">
      <h2>Seen in the last hour</h2>
      {#if reserveStatus?.scope === 'seen'}
        <p class={`notice small ${reserveStatus.ok ? 'ok' : 'bad'}`} role="status" data-testid="client-reserve-status">{reserveStatus.text}</p>
      {/if}
      {#if seenMissing.length}
        <p class="small muted" data-testid="seen-missing">Without {seenMissing.join(', ')}: they didn’t answer, so their clients aren’t listed.</p>
      {/if}
      {#if seen.length === 0}
        <p class="empty">No queries in the last hour.</p>
      {:else}
        <div class="table-wrap">
          <table>
            <thead><tr><th>Client</th><th>Device</th><th>Groups</th><th>Location</th>{#if showAffinity}<th data-testid="affinity-head">Servers<HelpButton id="affinity" /></th>{/if}<th class="num">Queries</th><th></th></tr></thead>
            <tbody>
              {#each shownSeen as c (c.key)}
                {@const lease = activeLeaseForIp(c.key)}
                {@const res = reservationForIp(c.key)}
                {@const matched = configured.find((x) => x.match.includes(c.key))}
                <tr>
                  <td class="mono"><ClientChip ip={c.key} onchanged={load} /></td>
                  <td>
                    <span class:mono={!!c.name && isHashed(c.name)}>{c.name ?? ''}</span><IdentityLine identity={identities[c.key]} />
                    {#if res}
                      <span class="badge info" data-testid="seen-reserved">reserved</span>
                    {:else if lease}
                      <span class="badge info" data-testid="seen-dhcp-lease">DHCP</span>
                      {#if isAdmin && dhcpEnabled && validMac(lease.mac)}
                        <button type="button" class="link small copy-btn" disabled={reserving} data-testid="reserve-this-address" onclick={() => reserveAddress('seen', lease.mac, lease.ip, lease.hostname, matched?.id)}>Reserve this address</button>
                      {/if}
                    {/if}
                  </td>
                  <td class="small">
                    {#each c.groups ?? [] as g (g)}<span class="group-chip" style:--gc={groupColor(g)}>{g}</span>{/each}
                  </td>
                  <td class="small"><LocationBadge loc={locationOfAddress(c.key)} /></td>
                  {#if showAffinity}
                    {@const a = affinity[c.key]}
                    <td class="small" data-testid="affinity" title={a ? a.nodes.map((n) => `${n.node}: ${num(n.queries)}`).join('\n') : ''}>{a?.label ?? ''}</td>
                  {/if}
                  <td class="num">{num(c.count)}</td>
                  <td class="num"><a href={href('/queries', { client: c.key })}>Queries</a> · <a href={compareHref([c.key])} data-testid="seen-compare" aria-label={`Compare ${c.name ?? c.key} with other devices`}>Compare</a> · <a href={href('/heatmap', { kind: 'client', key: c.key })}>When</a> · <button type="button" class="link small" onclick={() => openDevice(c.key, 'rhythm')} data-testid="open-rhythm">Rhythm</button> · <button type="button" class="link small" onclick={() => openDevice(c.key, 'timeline')} data-testid="open-timeline">Day</button> · <button type="button" class="link small" onclick={() => openDevice(c.key, 'policy')} data-testid="open-policy-seen">Policy</button></td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>
  {:else if tab === 'devices'}
    <section class="card">
      <h2>Devices</h2>
      {#if custom && (clientCreateReason || clientUpdateReason || clientRemoveReason)}
        <p class="hint muted small" data-testid="clients-perm-reason">{clientCreateReason ?? clientUpdateReason ?? clientRemoveReason}</p>
      {/if}
      {#if hintStatus}
        <p class={`notice small ${hintStatus.ok ? 'ok' : 'bad'}`} role="status" data-testid="cmdb-hint-status">{hintStatus.text}</p>
      {/if}
      {#if reserveStatus?.scope === 'devices'}
        <p class={`notice small ${reserveStatus.ok ? 'ok' : 'bad'}`} role="status" data-testid="client-reserve-status">{reserveStatus.text}</p>
      {/if}
      {#if configured.length === 0}
        <p class="empty">No devices yet. Click an address anywhere (here, the dashboard, or the query log) and choose “Name this device…”, or add <code>[[client]]</code> entries to the config file.</p>
      {:else}
        <div class="table-wrap">
          <table>
            <thead><tr><th>Name</th><th>Recognized by</th><th>Groups</th><th>Location</th><th>Defined in</th><th></th></tr></thead>
            <tbody>
              {#each shownConfigured as c (c.name)}
                {@const res = reservationForClient(c)}
                {@const lease = activeLeaseForClient(c)}
                <tr>
                  <td>
                    <strong>{c.name}</strong><IdentityLine identity={c.identity} />
                    <!-- REQ: DSC-925 (T44.0) — when the name last changed and what changed it. -->
                    <div class="muted small" data-testid="name-origin">
                      {nameOriginLine(c)}<HelpButton id="device-name-origin" />
                    </div>
                    <!-- REQ: DSC-919 (T31.10b) — when any matcher or key of this device was last seen (omitted at privacy level 1+). -->
                    {#if c.lastSeenAt}<div class="muted small" data-testid="device-last-seen">Last seen {ago(c.lastSeenAt)}</div>{/if}
                    <!-- REQ: DSC-919 (T42.1) — the device's ID, with a copy button; a file device without `id` gets the line that keeps it. -->
                    {#if c.id}
                      <div class="muted small" data-testid="device-id">
                        ID <code class="mono">{c.id}</code>
                        <button type="button" class="link small copy-btn" aria-label={`Copy the ID of ${c.name}`} onclick={() => copyVal(`id:${c.name}`, c.id ?? '')}>Copy</button>
                        <span role="status" aria-live="polite" data-testid="id-copy-status">{copyStatus(`id:${c.name}`)}</span>
                        <HelpButton id="device-id" />
                      </div>
                      {#if c.idFromNodeMap}
                        <div class="small notice warn" data-testid="id-not-in-file">
                          This ID is kept by WrenDNS for the name <b>{c.name}</b>: renaming the device in the config file makes a new device with a new ID.
                          To keep this one, add <code class="mono">{idLine(c.id)}</code> to its <code>[[client]]</code> entry first.
                          <button type="button" class="link small copy-btn" aria-label={`Copy the id line of ${c.name}`} onclick={() => copyVal(`line:${c.name}`, idLine(c.id ?? ''))}>Copy the line</button>
                          <span role="status" aria-live="polite">{copyStatus(`line:${c.name}`)}</span>
                        </div>
                      {/if}
                    {/if}
                    <!-- REQ: DSC-919 (T31.10a) — the person it belongs to (hashed at privacy level 1). -->
                    {#if c.owner}
                      <div class="muted small" data-testid="device-owner">
                        Owner <span class:mono={c.ownerHidden}>{c.owner}</span>{#if c.ownerHidden} <span class="muted">(hidden at this privacy level)</span>{/if}
                        <HelpButton id="device-owner" />
                      </div>
                    {/if}
                    <!-- REQ: DSC-919, DSC-901 (T31.10a) — the CMDB companion's hint, beside the configured name, never instead of it. -->
                    {#if c.cmdbHint}
                      {@const h = c.cmdbHint}
                      <div class="small" data-testid="cmdb-hint">
                        <span class="badge info">from the CMDB</span>
                        <b class:mono={h.nameHidden}>{h.name}</b>{#if h.class} <span class="muted">({h.class})</span>{/if}
                        {#if h.stale}<span class="badge warn" data-testid="cmdb-hint-stale" title={`Written ${ago(h.at)}: older than 7 days`}>stale</span>{/if}
                        {#if h.nameHidden}
                          <span class="muted">(hidden at this privacy level)</span>
                        {:else if h.name !== c.name && (canEdit || custom) && c.source === 'api'}
                          <button type="button" class="link small copy-btn" disabled={!canUpdateClient} title={clientUpdateReason ?? undefined} aria-label={`Use the CMDB name for ${c.name}`} onclick={() => useHintName(c)}>Use this name</button>
                        {:else if h.name !== c.name && c.source !== 'api'}
                          <span class="muted">(defined in the config file: change the name there)</span>
                        {/if}
                        <HelpButton id="cmdb-hint" />
                        <!-- REQ: DSC-918 (T31.24) — with the cmdb companion registered, the device's CI opens in the shell. -->
                        {#if cmdbCompanion}
                          <a class="small" href={cmdbHref(h.uid)} data-testid="cmdb-open-ci">Open in CMDB</a>
                        {/if}
                      </div>
                    {/if}
                    <!-- REQ: OPS-008, DSC-919 (T51.5) — own DHCPv4 lease or reservation, and admin Reserve action. -->
                    {#if res || lease}
                      <div class="muted small" data-testid="client-dhcp">
                        {#if res}
                          <span class="badge info" data-testid="client-reserved">DHCP reservation</span>
                          <span class="mono">{res.reservation.ip}</span>
                          {#if res.reservation.mac} (<span class="mono">{res.reservation.mac}</span>){/if}{#if priv === 0 && res.reservation.hostname} · {res.reservation.hostname}{/if}
                        {:else if lease}
                          <span class="badge info" data-testid="client-lease">DHCP lease</span>
                          <span class="mono">{lease.ip}</span>{#if lease.hostname} · <span class:mono={isHashed(lease.hostname)}>{lease.hostname}</span>{/if}{#if lease.node} ({lease.node}){/if}
                          {#if isAdmin && dhcpEnabled && validMac(lease.mac)}
                            <button type="button" class="link small copy-btn" disabled={reserving} data-testid="reserve-this-address" onclick={() => reserveAddress('devices', lease.mac, lease.ip, lease.hostname, c.id)}>Reserve this address</button>
                          {/if}
                        {/if}
                        <HelpButton id="client-dhcp-reservation" />
                      </div>
                    {/if}
                  </td>
                  <td class="mono small">{c.match.join(', ')}</td>
                  <td class="small">
                    <!-- REQ: FLT-005 — the groups that apply, and where they come from (ADR-050). -->
                    {#each c.effectiveGroups ?? [] as g (g)}<span class="group-chip" style:--gc={groupColor(g)}>{g}</span>{/each}
                    {#if (c.effectiveGroups ?? []).length === 0}
                      <span class="muted">its network's group, wherever it's seen</span>
                    {:else if fromText[c.groupsFrom ?? '']}
                      <div class="muted">{fromText[c.groupsFrom ?? '']}</div>
                    {/if}
                  </td>
                  <td class="small"><LocationBadge loc={c.location ? { slug: c.location, label: c.locationName ?? c.location, pinned: !!c.locationPinned } : null} /></td>
                  <td class="small">{c.source === 'api' ? 'the UI / API' : 'config file'}</td>
                  <td class="num nowrap">
                    <button type="button" class="link small" onclick={() => openDevice(c.name, 'policy')} data-testid="open-policy" aria-label={`Policy of ${c.name}`}>Policy</button>
                    {#if c.id}<button type="button" class="link small" onclick={() => openDevice(c.name, 'keys')} data-testid="open-keys" aria-label={`Keys of ${c.name}`}>Keys</button>{/if}
                    {#if c.id}<button type="button" class="link small" onclick={() => openDevice(c.name, 'links')} data-testid="open-links" aria-label={`Links of ${c.name}`}>Links</button>{/if}
                    {#if c.source === 'api' && (canEdit || custom)}
                      <button class="link small" disabled={!canRemoveClient} title={clientRemoveReason ?? undefined} onclick={() => remove(c.name)} aria-label={`Forget ${c.name}`}>Forget</button>
                    {/if}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>
  {:else if tab === 'workloads'}
    <section class="card" data-testid="workloads">
      <div class="card-head">
        <h2>Kubernetes workloads<HelpButton id="kubernetes-workloads" /></h2>
        <label class="small">
          Namespace
          <select bind:value={namespace} aria-label="Namespace" data-testid="workload-namespace">
            <option value="">All</option>
            {#each namespaces as n (n)}<option value={n}>{n}</option>{/each}
          </select>
        </label>
      </div>
      <p class="muted small">
        Each workload is one device, whichever pods it runs: its queries, anomalies, and timeline survive rollouts. Its
        group comes from a <code>wrendns.com/group</code> label on its pods or namespace, a rule, or the default group.
        Counts cover the last 24 hours.
      </p>
      <div class="table-wrap">
        <table>
          <thead
            ><tr
              ><th>Workload</th><th>Group</th><th class="num">Pods</th><th class="num" title="In the last 24 hours">Queries</th><th class="num" title="In the last 24 hours">Blocked</th><th>Last seen</th><th></th></tr
            ></thead
          >
          <tbody>
            {#each shownWorkloads as w (w.name)}
              <tr data-testid="workload-row">
                <td class="mono nowrap" title={kindText[w.kind] ?? w.kind}><ClientChip ip={w.key} name={w.name} onchanged={load} /></td>
                <td class="small nowrap">
                  {#if w.group}<span class="group-chip" style:--gc={groupColor(w.group)}>{w.group}</span>{/if}
                  <div class="muted" data-testid="group-from">{groupFromText[w.groupFrom] ?? w.groupFrom}</div>
                </td>
                <td class="num" title={w.pods.map((p) => `${p.name} ${p.addresses.join(' ')}${p.terminating ? ' (terminating)' : ''}`).join('\n')}>{w.pods.filter((p) => !p.terminating).length}</td>
                <td class="num">{num(w.queries24h)}</td>
                <td class="num">{num(w.blocked24h)}</td>
                <td class="small">{w.lastSeen ? ago(Date.parse(w.lastSeen) / 1000) : 'not in the last day'}</td>
                <td class="num nowrap"><a href={href('/queries', { client: w.name })}>Queries</a> · <button type="button" class="link" onclick={() => openDevice(w.key, 'timeline')}>Day</button></td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </section>
  {:else}
    <section class="card" data-testid="discovered">
      <h2>Discovered on your network<HelpButton id="offline-leases" /></h2>
      <p class="muted small">
        Names from WrenDNS's own DHCPv4 leases (on the <a href="#/dhcp">DHCP</a> page), your routers (UniFi, OPNsense, and Home Assistant, on the <a href="#/routers">Routers</a> page), or that
        devices announced themselves over mDNS (<code>[clients] mdns</code>). Unnamed devices already show these names; click an address to keep
        one, change it, or put the device in a group. A client marked <em>offline</em> is one the router remembers but doesn't see now: it
        names nothing in DNS and isn't counted as a device, so this list (and its count) can be longer than the device counts on the Networks page.
      </p>
      {#if reserveStatus?.scope === 'discovered'}
        <p class={`notice small ${reserveStatus.ok ? 'ok' : 'bad'}`} role="status" data-testid="client-reserve-status">{reserveStatus.text}</p>
      {/if}
      {#if priv >= 2 && !isAdmin && dhcpEnabled}
        <p class="notice small" data-testid="dhcp-priv-notice">
          Privacy level {priv} hides individual WrenDNS DHCP leases from non-administrators. Pool counts remain on the <a href="#/dhcp">DHCP</a> page.
        </p>
      {/if}
      {#if found.length === 0}
        <p class="empty">Nothing discovered yet. Serve a pool on the <a href="#/dhcp">DHCP</a> page, add a router on the <a href="#/routers">Routers</a> page, or set <code>[clients] mdns = true</code>.</p>
      {:else}
        <div class="table-wrap">
          <table>
            <thead><tr><th>Address</th><th>Name it gave</th><th>DNS name</th><th>IPv6<HelpButton id="device-ipv6" /></th><th>From</th><th>Location</th><th>MAC</th><th>In WrenDNS</th></tr></thead>
            <tbody>
              {#each shownFound as l (`${l.ip}:${l.source}:${l.mac}`)}
                {@const rowKey = `dns:${l.ip}:${l.source}:${l.mac}`}
                {@const isRes = !!l.reserved || !!reservationForIp(l.ip)}
                {@const matched = configured.find((x) => x.match.includes(l.ip))}
                <tr>
                  <td class="mono"><ClientChip ip={l.ip} onchanged={load} />{#if l.offline}
                      <span class="badge warn" data-testid="offline-badge" title="The router remembers this client but doesn't see it now">offline</span>
                    {/if}</td>
                  <td class:mono={!!l.hostname && isHashed(l.hostname)}>
                    {l.hostname ?? ''}
                    {#if l.staleRouterName}
                      {@const sr = l.staleRouterName}
                      <!-- REQ: DSC-925 (T44.7) — a router name contradicted by a newer DHCP hostname or mDNS name for the same MAC. -->
                      <div class="muted small" data-testid="stale-router-name">
                        <span class="badge warn" data-testid="stale-router-badge">stale</span>
                        {sr.router ? `Router (${sr.router})` : 'Router'}: <span class:mono={isHashed(sr.name)}>{sr.name}</span>{#if sr.confirmedAt} · last confirmed {ago(sr.confirmedAt)}{/if}
                        <HelpButton id="stale-router-name" />
                      </div>
                    {/if}
                  </td>
                  <td class="mono small" data-testid="dns-name">
                    {#if l.dnsName}
                      {l.dnsName}
                      <button type="button" class="link small copy-btn" aria-label={'Copy ' + l.dnsName} onclick={() => copyVal(rowKey, l.dnsName ?? '')}>Copy</button>
                      <span class="small muted" role="status" aria-live="polite" data-testid="copy-status">{copyStatus(rowKey)}</span>
                    {:else}<span class="muted">none</span>{/if}
                  </td>
                  <td class="mono small" data-testid="ipv6">
                    {#if l.ipv6?.length}
                      {#each l.ipv6 as a (a)}<div>{a}</div>{/each}
                    {:else}<span class="muted">none</span>{/if}
                  </td>
                  <td><span class="badge info" data-testid="named-by">{sourceLabel(l)}</span></td>
                  <td class="small"><LocationBadge loc={locationOfAddress(l.ip)} /></td>
                  <td class="mono small">{l.mac}</td>
                  <td class="small">
                    {#if named(l.ip)}<strong>{l.clientName}</strong>{:else}<span class="muted">not named yet</span>{/if}
                    {#if isRes}
                      <span class="badge info" data-testid="lease-reserved">reserved</span>
                    {:else if l.source === 'dhcp' && isActiveLease(l) && isAdmin && dhcpEnabled && validMac(l.mac)}
                      <button type="button" class="link small copy-btn" disabled={reserving} data-testid="reserve-this-address" onclick={() => reserveAddress('discovered', l.mac, l.ip, l.hostname, matched?.id)}>Reserve this address</button>
                    {/if}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>
  {/if}
  </TabPanel>
  <IdentifySettingsCard onchanged={load} />
  <!-- REQ: API-908 (T42.5) — what a linked computer is told to use for DNS. -->
  <ConfigEditor
    kind="clients"
    path="clients-settings"
    singleton
    role="admin"
    title="DNS servers for your devices"
    noun="DNS servers for your devices"
    fields={RESOLVER_FIELDS}
    summary={(d) => (d.resolvers as string[] | undefined)?.join(', ') || "every node's own DNS address"}
    help="device-links"
  />
  {#if rhythmFor}
    <Drawer title={drawerTitle} onclose={closeDevice}>
      <div class="seg" role="group" aria-label="Device view">
        <button type="button" aria-pressed={view === 'rhythm'} onclick={() => openDevice(rhythmFor, 'rhythm')} data-testid="device-rhythm">Rhythm</button>
        <button type="button" aria-pressed={view === 'timeline'} onclick={() => openDevice(rhythmFor, 'timeline')} data-testid="device-timeline">Timeline</button>
        <button type="button" aria-pressed={view === 'policy'} onclick={() => openDevice(rhythmFor, 'policy')} data-testid="device-policy">Policy</button>
        {#if drawerClient?.id}<button type="button" aria-pressed={view === 'keys'} onclick={() => openDevice(rhythmFor, 'keys')} data-testid="device-keys-tab">Keys</button>{/if}
        {#if drawerClient?.id}<button type="button" aria-pressed={view === 'links'} onclick={() => openDevice(rhythmFor, 'links')} data-testid="device-links-tab">Links</button>{/if}
      </div>
      <!-- REQ: OBS-907 (T58.4) — from a device's page: what it had blocked, next to another device. -->
      <p class="small"><a href={compareHref([rhythmFor])} data-testid="device-compare">Compare what this device had blocked with another device</a><HelpButton id="compare-devices" /></p>
      {#if assistantEntry.available}
        <!-- REQ: API-913, AGT-901 (T59.5) — launch the built-in assistant seeded with this device's profile. -->
        <p class="small"><button type="button" class="link small" data-testid="device-ask-assistant" disabled={askingAssistant} onclick={() => askAboutDevice(rhythmFor)}>Ask the assistant about this</button><HelpButton id="assistant" /></p>
      {/if}
      {#if askAssistantError}
        <ErrorNote error={askAssistantError} />
      {/if}
      {#if drawerRes || drawerLease}
        <p class="small muted" data-testid="drawer-dhcp">
          {#if drawerRes}
            <span class="badge info">DHCP reservation</span> <span class="mono">{drawerRes.reservation.ip}</span>
            {#if drawerRes.reservation.mac} (<span class="mono">{drawerRes.reservation.mac}</span>){/if}{#if priv === 0 && drawerRes.reservation.hostname} · {drawerRes.reservation.hostname}{/if}
          {:else if drawerLease}
            <span class="badge info">DHCP lease</span> <span class="mono">{drawerLease.ip}</span>{#if drawerLease.hostname} · <span class:mono={isHashed(drawerLease.hostname)}>{drawerLease.hostname}</span>{/if}{#if drawerLease.node} ({drawerLease.node}){/if}
            {#if isAdmin && dhcpEnabled && validMac(drawerLease.mac)}
              <button type="button" class="link small copy-btn" disabled={reserving} data-testid="drawer-reserve-this-address" onclick={() => reserveAddress('drawer', drawerLease.mac, drawerLease.ip, drawerLease.hostname, drawerClient?.id)}>Reserve this address</button>
            {/if}
          {/if}
          <HelpButton id="client-dhcp-reservation" />
        </p>
      {/if}
      {#if reserveStatus?.scope === 'drawer'}
        <p class={`notice small ${reserveStatus.ok ? 'ok' : 'bad'}`} role="status" data-testid="client-reserve-status">{reserveStatus.text}</p>
      {/if}
      {#if view === 'policy'}
        <p class="muted small">Every filter and rule that applies to this device, and why.</p>
        <PolicyPanel client={rhythmFor} />
      {:else if view === 'keys' && drawerClient?.id}
        <DeviceKeys id={drawerClient.id} name={drawerClient.name} canChange={isAdmin} />
      {:else if view === 'links' && drawerClient?.id}
        <DeviceLinks id={drawerClient.id} name={drawerClient.name} matches={drawerClient.match} fixed={drawerClient.fixed ?? []} editable={drawerClient.source === 'api'} canChange={isAdmin} onmatched={load} />
      {:else if view === 'timeline'}
        <p class="muted small">This device's day from the query log: a lane per domain it talks to, the answer time below, and what happened above.<HelpButton id="device-timeline" /></p>
        <DeviceTimeline client={rhythmFor} />
      {:else}
      <p class="muted small">How regularly this device asks for each domain it talks to most: each column is a gap between two queries (log scale), darker where more of them fall. One dark cell is a timer; a smear is a person.<HelpButton id="rhythm" /></p>
      <ErrorNote error={rhythmError} />
      {#if rhythm}
        {#if !rhythm.available}
          <p class="empty">The anomaly engine is off (<code>[telemetry.anomaly] enabled</code>), so nothing measures the rhythm.</p>
        {:else}
          <RhythmStrip rows={rhythm.domains} client={rhythm.client} binsS={rhythm.binsS} />
          {#if rhythm.missingNodes?.length}<p class="muted small">Not answering: {rhythm.missingNodes.join(', ')}.</p>{/if}
        {/if}
      {/if}
      {/if}
    </Drawer>
  {/if}
</div>
