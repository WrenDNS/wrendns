<script lang="ts">
  // REQ: API-013, API-010, API-011, FLT-005 (T24.15) — the networks your routers report (subnet,
  // VLAN, DHCP pool, domain, router), with the group that covers each one, how many devices are
  // in it and how full it is. A row opens its devices with their DNS names. Operators can make a
  // group from a network that no group covers (it opens the Groups editor with `networks` filled).
  import { api, type S } from '../lib/api';
  import { navigate } from '../lib/router.svelte';
  import { num, pct } from '../lib/format';
  import { can } from '../lib/session.svelte';
  import Drawer from '../lib/components/Drawer.svelte';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import HelpButton from '../lib/components/HelpButton.svelte';
  import LocationBadge from '../lib/components/LocationBadge.svelte';
  import LocationFilter from '../lib/components/LocationFilter.svelte';
  import { loadLocations, locationOfAddress, locationOfNetwork } from '../lib/locations.svelte';
  import { isHashed } from '../lib/icons/brands.svelte';

  type Net = S['NetworkInfo'];
  let networks = $state<Net[]>([]);
  let error = $state<unknown>(null);
  let loaded = $state(false);
  // REQ: API-013 (T24.41) — a replica reads the routers through the primary; when it can't, it says so.
  let missing = $state<string[]>([]);
  let leases = $state<S['DhcpLease'][]>([]);
  let leasesLoaded = $state(false);
  let leaseError = $state<unknown>(null);
  let open = $state<Net | null>(null);
  const operator = $derived(can('operator'));

  function load() {
    api
      .networks()
      .then((r) => {
        networks = r.items;
        missing = r.missingNodes ?? [];
        error = null;
      })
      .catch((e) => (error = e))
      .finally(() => (loaded = true));
  }
  $effect(load);
  // REQ: DSC-914 (T36.10c) — the location of each network, and a filter on it.
  let locFilter = $state('');
  $effect(() => {
    void loadLocations();
  });
  const shown = $derived(networks.filter((n) => !locFilter || locationOfNetwork(n.subnet)?.slug === locFilter));

  // IPv4 membership without a library: is `ip` inside `cidr`?
  function ipToInt(ip: string): number | null {
    const parts = ip.split('.');
    if (parts.length !== 4) return null;
    let n = 0;
    for (const p of parts) {
      if (!/^\d{1,3}$/.test(p) || Number(p) > 255) return null;
      n = n * 256 + Number(p);
    }
    return n;
  }
  function inSubnet(ip: string, cidr: string): boolean {
    const [net, bitsText] = cidr.split('/');
    const bits = Number(bitsText ?? 32);
    const a = ipToInt(ip);
    const b = ipToInt(net ?? '');
    if (a === null || b === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return false;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return ((a & mask) >>> 0) === ((b & mask) >>> 0);
  }

  // The devices on the open network, from the routers' DHCP leases and mDNS (fetched when opened).
  const devices = $derived(open ? leases.filter((l) => inSubnet(l.ip, open!.subnet)) : []);
  // The device list is IPv4 only (the DHCP and mDNS addresses it is built from), so an IPv6 network
  // has no rows here even when its row counts devices. Say so, rather than "no devices".
  const noDevicesText = $derived.by(() => {
    if (!open) return '';
    if (open.subnet.includes(':')) return 'This is an IPv6 network. The device list shows IPv4 addresses only, so its devices are not listed here.';
    if (open.devices > 0) return `${num(open.devices)} devices are counted on this network, but none of them has a DHCP or mDNS address in the list.`;
    return 'No devices known on this network yet.';
  });
  function show(n: Net) {
    open = n;
    leaseError = null;
    leasesLoaded = false;
    api
      .dhcpLeases()
      .then((r) => (leases = r.items))
      .catch((e) => (leaseError = e))
      .finally(() => (leasesLoaded = true));
  }

  // REQ: FLT-005 (T24.15) — "Make a group from this network": the Groups editor opens with the
  // network filled in. Shown only where no group covers the network yet.
  function makeGroup(n: Net) {
    const name = n.name.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '') || 'network';
    navigate('/groups', { draft: 'network', name, networks: n.subnet });
  }

  const dhcp = (n: Net) => (n.dhcpStart && n.dhcpEnd ? `${n.dhcpStart} – ${n.dhcpEnd}` : 'none');
  const groupOnly = (n: Net) => n.source === 'group';
  const thisNode = (n: Net) => n.source === 'interface';
</script>

<div class="page">
  <h1>Networks<HelpButton id="networks" /></h1>
  <ErrorNote {error} />
  <p class="muted small">
    The LANs and VLANs your routers report, the networks this node is directly on (its own LAN and any tagged VLAN
    interfaces), and any client group's networks nothing reported. Each shows the group that covers it and how many devices
    are in it, so you can see which networks are filling up.
  </p>

  {#if missing.length}
    <p class="notice warn small" role="status" data-testid="networks-missing">
      {missing.join(', ')} didn't answer, and it reads the routers, so the router networks and their devices are missing here. This
      list shows what this node knows itself.
    </p>
  {/if}

  <LocationFilter bind:value={locFilter} />
  <section class="card">
    {#if loaded && networks.length === 0 && !error}
      <p class="empty" data-testid="networks-empty">
        No networks yet. They come from the routers you connect (a <code>[[router]]</code> in the config file: UniFi, OPNsense or
        Home Assistant), from the networks this node is on, and from the networks of your client groups.
      </p>
    {:else if networks.length}
      <div class="table-wrap">
        <table data-testid="networks-table">
          <thead>
            <tr>
              <th>Name</th>
              <th class="wide">Purpose</th>
              <th>Subnet</th>
              <th class="num">VLAN</th>
              <th class="wide">Gateway</th>
              <th class="wide">DHCP pool</th>
              <th class="wide">Domain</th>
              <th>Router</th>
              <th>Group</th>
              <th>Location</th>
              <th class="num wide">Size</th>
              <th class="num">Devices</th>
              <th>Share used</th>
              <th class="num wide">Outside pool</th>
              {#if operator}<th></th>{/if}
            </tr>
          </thead>
          <tbody>
            {#each shown as n (n.subnet + n.source + (n.router ?? ''))}
              <tr data-testid="network-row">
                <td>
                  <button type="button" class="link" onclick={() => show(n)} data-testid="network-open">{n.name}</button>
                  {#if thisNode(n)}<span class="badge info" data-testid="this-node">this node</span>{/if}
                </td>
                <td class="small wide">{n.purpose ?? '–'}</td>
                <td class="mono">{n.subnet}</td>
                <td class="num">{n.vlan ?? '–'}</td>
                <td class="mono small wide">{n.gateway ?? '–'}</td>
                <td class="mono small wide">
                  {#if n.dhcpStart && n.dhcpEnd}
                    <div data-testid="network-router-dhcp">
                      {dhcp(n)}
                      <span class="badge warn" data-testid="network-router-dhcp-on">router DHCP on</span>
                    </div>
                  {:else if !n.dhcpPool}
                    none
                  {/if}
                  {#if n.dhcpPool}
                    <div data-testid="network-wrendns-pool">
                      <span class="badge info">{n.dhcpPool.name}</span>
                      {#if n.dhcpPool.relayAgents?.length}
                        <span class="badge info" data-testid="network-dhcp-relayed" title={n.dhcpPool.relayAgents.join(', ')}>relayed</span><HelpButton id="dhcp-relayed-pools" />
                      {/if}
                      <span>{n.dhcpPool.rangeStart} – {n.dhcpPool.rangeEnd}</span>
                      <span class="muted">({n.dhcpPool.state}, {n.dhcpPool.active}/{n.dhcpPool.total})</span>
                      {#if n.dhcpPool.routerDhcpOverlap}
                        <span class="badge warn" data-testid="network-dhcp-overlap">overlap</span>
                      {/if}
                    </div>
                  {/if}
                </td>
                <td class="mono small wide">{n.domain ?? '–'}</td>
                <td class="small">{n.router ?? '–'}</td>
                <td class="small">
                  {#if n.group}{n.group}{:else}<span class="muted">none</span>{/if}
                  {#if groupOnly(n)}<span class="badge info" data-testid="group-only">group only</span>{/if}
                </td>
                <td class="small"><LocationBadge loc={locationOfNetwork(n.subnet)} /></td>
                <td class="num wide">{num(n.addresses)}</td>
                <td class="num">{num(n.devices)}</td>
                <td>
                  <span class="meter" role="img" aria-label="{pct(n.usedPercent, 0)} used"><span style:width="{Math.min(100, Math.max(0, n.usedPercent))}%"></span></span>
                  <span class="small">{pct(n.usedPercent, 0)}</span>
                </td>
                <td class="num wide">{num(n.outsidePool)}</td>
                {#if operator}
                  <td class="actions">
                    {#if !n.group}
                      <button type="button" class="link small" onclick={() => makeGroup(n)} data-testid="make-group">Make a group from this network</button>
                    {/if}
                  </td>
                {/if}
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {:else if !loaded}
      <p class="muted small">Loading…</p>
    {/if}
  </section>

  {#if open}
    {@const net = open}
    <Drawer title={`${net.name} · ${net.subnet}`} onclose={() => (open = null)}>
      <p class="muted small">
        The devices on this network, from WrenDNS DHCP, the routers' DHCP and mDNS, with the DNS name each one answers as. A device marked
        <em>offline</em> is one the router remembers but doesn't see now; it has no DNS name and isn't counted in the device count.<HelpButton id="offline-leases" />
        {#if net.outsidePool}{num(net.outsidePool)} of {num(net.devices)} are outside the DHCP pool (fixed addresses).{/if}
      </p>
      <ErrorNote error={leaseError} />
      {#if devices.length}
        <div class="table-wrap">
          <table data-testid="network-devices">
            <thead><tr><th>Address</th><th>DNS name</th><th>IPv6</th><th>Name it gave</th><th>From</th><th>Location</th></tr></thead>
            <tbody>
              {#each devices as d (`${d.ip}:${d.source}:${d.mac}`)}
                <tr>
                  <td class="mono">{d.ip}{#if d.offline}
                      <span class="badge warn" data-testid="offline-badge" title="The router remembers this client but doesn't see it now">offline</span>
                    {/if}</td>
                  <td class="mono small" data-testid="network-dns-name">{d.dnsName ?? 'none'}</td>
                  <td class="mono small" data-testid="network-ipv6">{d.ipv6?.length ? d.ipv6.join(', ') : 'none'}</td>
                  <td class:mono={!!d.hostname && isHashed(d.hostname)}>{d.hostname ?? ''}</td>
                  <td class="small">{d.source === 'router' && d.router ? `router: ${d.router}` : d.source === 'dhcp' ? (d.node ? `WrenDNS DHCP: ${d.node}` : 'WrenDNS DHCP') : d.source}</td>
                  <td class="small"><LocationBadge loc={locationOfAddress(d.ip)} /></td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {:else if leasesLoaded && !leaseError}
        <p class="empty" data-testid="network-no-devices">{noDevicesText}</p>
      {/if}
      {#if operator && !net.group}
        <div class="row-actions">
          <button type="button" onclick={() => makeGroup(net)}>Make a group from this network</button>
          <HelpButton id="network-group" />
        </div>
      {/if}
    </Drawer>
  {/if}
</div>

<style>
  .meter {
    display: inline-block;
    width: 64px;
    height: 8px;
    margin-right: 6px;
    border-radius: var(--radius-sm);
    background: var(--border);
    overflow: hidden;
    vertical-align: middle;
  }
  .meter > span {
    display: block;
    height: 100%;
    background: var(--accent);
  }
  .actions {
    white-space: nowrap;
  }
  .row-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  /* Phone width: the secondary columns (purpose, gateway, pool, domain, sizes) are left to the drawer. */
  @media (max-width: 720px) {
    .wide {
      display: none;
    }
  }
</style>
