<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: DSC-917 (T36.10f; ADR-1097, ADR-1231) — the local names published in a public zone: one entry each, with where
  // its records stand and why. An admin adds a name (checked first), publishes it now, or takes it away. Checking
  // asks what the device's MAC or the record's address is now, and Save sends exactly what Check showed: when it
  // changed in between, the node refuses and the admin checks again.
  import { api, type S } from '../api';
  import { can } from '../session.svelte';
  import { poll } from '../poll';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';
  import PublicRecords from './PublicRecords.svelte';

  type Def = { name: string; provider: string; device?: string; mac?: string; record?: string; location?: string; router?: string; wan?: string; enabled: boolean; ipv4: boolean; ipv6: boolean; address4?: string; address6?: string; ttl: number; debounce_secs: number; min_interval_secs: number };
  type Form = Def & { source: string; isNew: boolean };
  const admin = $derived(can('admin'));
  let list = $state<S['PublicNameList'] | null>(null);
  let error = $state<unknown>(null);
  let form = $state<Form | null>(null);
  let checked = $state<{ of: string; change: S['ConfigChange'] } | null>(null);
  let done = $state<{ name: string; result: S['DynamicDnsResult'] } | null>(null);
  let asking = $state<{ name: string; what: 'withdraw' | 'delete' } | null>(null);
  let busy = $state(false);
  let providers = $state<string[]>([]);
  let devices = $state<string[]>([]);
  let records = $state<string[]>([]);
  let locations = $state<string[]>([]);
  let routers = $state<string[]>([]);
  const defOf = (e: S['PublicNameEntry']) => e.definition as unknown as Def;

  const load = () =>
    api
      .publicNames()
      .then((r) => (list = r))
      .catch((e) => (error = e));
  $effect(() => poll(load, 15_000));

  async function run(f: () => Promise<unknown>) {
    busy = true;
    error = null;
    try {
      await f();
      await load();
    } catch (e) {
      error = e;
    } finally {
      busy = false;
    }
  }
  const edit = (d: Def | null) =>
    run(async () => {
      const [p, c, r, l, g] = await Promise.all([api.dnsProviders(), api.clients(), api.localNames(), api.locations(), api.routers()]);
      locations = l.items.map((x) => x.slug);
      routers = g.items.filter((x) => x.kind !== 'home_assistant').map((x) => x.name);
      providers = p.items.filter((x) => x.kind !== 'delegated').map((x) => x.name);
      devices = c.items.map((x) => x.name);
      records = r.items.filter((x) => x.records.some((y) => y.type === 'A' || y.type === 'AAAA')).map((x) => x.name);
      checked = done = asking = null;
      form = d
        ? { ...d, isNew: false, source: d.device ? `d:${d.device}` : d.record ? `r:${d.record}` : `l:${d.location}` }
        : { isNew: true, source: '', name: '', provider: providers[0] ?? '', enabled: true, ipv4: false, ipv6: true, ttl: 60, debounce_secs: 120, min_interval_secs: 60 };
    });
  // Check leaves the MAC and a record's address out, so the node answers with what they are now.
  const body = (f: Form) => {
    const of = (k: string) => (f.source.startsWith(k) ? f.source.slice(2) : undefined);
    const device = of('d:');
    const location = of('l:');
    const { provider, enabled, ipv4, ipv6, ttl, debounce_secs, min_interval_secs } = f;
    return { provider, enabled, ipv4, ipv6, ttl, debounce_secs, min_interval_secs, device, record: of('r:'), location, router: (location && f.router) || undefined, wan: (location && f.wan?.trim()) || undefined, address4: (device && f.address4?.trim()) || undefined, address6: (device && f.address6?.trim()) || undefined };
  };
  // A home's own address is an IPv4 one as a rule; a device's public address an IPv6 one.
  const picked = (f: Form) => {
    if (f.isNew) f.ipv6 = !(f.ipv4 = f.source.startsWith('l:'));
  };
  const save = (dryRun: boolean) =>
    run(async () => {
      if (!form) return;
      const of = JSON.stringify(form);
      // REQ: DSC-917 (ADR-1231 point 3) — a followed device has no address here, so it stays followed.
      const { mac, address4, address6 } = (dryRun ? {} : (checked?.change.after ?? {})) as Partial<Def>;
      const seen = dryRun ? {} : { mac, address4, address6 };
      const change = await api.putPublicName(form.name.trim().toLowerCase(), { ...body(form), ...seen }, dryRun);
      if (dryRun) checked = { of, change };
      else form = checked = null;
    });
  const act = (name: string, op: 'update' | 'withdraw', dryRun: boolean) =>
    run(async () => {
      asking = null;
      done = { name, result: await api.publicNameAct(name, op, dryRun) };
    });
  const remove = (name: string) =>
    run(async () => {
      asking = done = null;
      await api.deletePublicName(name);
    });
</script>

<section class="card" data-testid="public-names">
  <h2>Published names<HelpButton id="public-names" /></h2>
  <p class="muted small">Local names an admin chose to publish in public DNS, one by one. A published name and its address are visible to everyone on the internet.</p>
  <ErrorNote {error} />
  {#if form}
    {@const f = form}
    <form class="stack" onsubmit={(e) => { e.preventDefault(); void save(false); }} data-testid="pn-form">
      <p class="notice warn small" data-testid="pn-warning">
        {#if f.source.startsWith('l:')}Everyone on the internet will be able to look up this name and your home's own internet address. It opens no port: forward that on the router.
        {:else}Everyone on the internet will be able to look up this name and its address. It opens nothing in your firewall.{/if}
      </p>
      <label>Public name <input class="mono" bind:value={f.name} readonly={!f.isNew} required maxlength="253" placeholder="nas.example.net" /></label>
      <label>
        What it stands for
        <select bind:value={f.source} onchange={() => picked(f)} required>
          <optgroup label="Devices (the address is followed)">{#each devices as d (d)}<option value={`d:${d}`}>{d}</option>{/each}</optgroup>
          <optgroup label="Records (the address is confirmed)">{#each records as r (r)}<option value={`r:${r}`}>{r}</option>{/each}</optgroup>
          <optgroup label="Your router's internet address (port forwarding)">{#each locations as l (l)}<option value={`l:${l}`}>{l}</option>{/each}</optgroup>
        </select>
      </label>
      <label>
        DNS provider
        <select bind:value={f.provider} required>{#each providers as p (p)}<option>{p}</option>{/each}</select>
        {#if !providers.length}<span class="muted small">Add one first: <a href="#/settings?tab=dns-providers">Settings, DNS providers</a>.</span>{/if}
      </label>
      <label class="check-line"><input type="checkbox" bind:checked={f.ipv6} /> Publish IPv6 (AAAA)</label>
      <label class="check-line"><input type="checkbox" bind:checked={f.ipv4} /> Publish IPv4 (A)</label>
      {#if f.source.startsWith('d:')}
        {#if f.ipv6}<label>Only this IPv6 address <input class="mono" bind:value={f.address6} placeholder="needed when the device has several" /></label>{/if}
        {#if f.ipv4}<label>Only this IPv4 address <input class="mono" bind:value={f.address4} placeholder="needed when the device has several" /></label>{/if}
      {/if}
      {#if f.source.startsWith('l:')}
        <label>
          Router
          <select bind:value={f.router}><option value={undefined}>The only one that can say</option>{#each routers as r (r)}<option>{r}</option>{/each}</select>
        </label>
        <label>WAN interface <input class="mono" bind:value={f.wan} maxlength="32" placeholder="the active one" /></label>
      {/if}
      <label class="check-line"><input type="checkbox" bind:checked={f.enabled} data-testid="pn-enabled" /> On</label>
      <details>
        <summary>Timing</summary>
        <label>TTL, seconds <input type="number" min="30" max="86400" bind:value={f.ttl} /></label>
        <label>A new address must stand for, seconds <input type="number" min="30" max="3600" bind:value={f.debounce_secs} /></label>
        <label>At most one write in, seconds <input type="number" min="60" max="86400" bind:value={f.min_interval_secs} /></label>
      </details>
      {#if checked}
        <div class="notice small" data-testid="pn-preview">
          <p>{checked.change.impact}</p>
          {#each checked.change.warnings as w, i (i)}<p>{w}</p>{/each}
        </div>
      {/if}
      <div class="row">
        <button type="button" disabled={busy} onclick={() => save(true)}>Check</button>
        <button type="submit" class="primary" disabled={busy || checked?.of !== JSON.stringify(f)}>Save</button>
        <button type="button" onclick={() => (form = null)}>Cancel</button>
      </div>
    </form>
  {:else if list}
    {#if list.blocked}<p class="notice warn small" role="status" data-testid="pn-blocked">Nothing is published now: {list.blocked}</p>{/if}
    {#each list.items as e (e.name)}
      {@const d = defOf(e)}
      <div class="stack" data-testid="pn-entry">
        <p class="small"><code>{e.name}</code> for {d.device ? 'the device' : d.record ? 'the record' : 'the internet address of'} {d.device ?? d.record ?? d.location} through {d.provider}{#if e.providerDryRun} <span class="badge warn">provider in dry run</span>{/if}</p>
        <PublicRecords records={e.records} testid="pn-records" />
        {#if done?.name === e.name}<PublicRecords done={done.result} testid="pn-done" />{/if}
        {#if admin && asking?.name === e.name}
          <p class="notice warn small" data-testid="pn-ask">
            {#if asking.what === 'withdraw'}Delete the public A and AAAA records of <code>{e.name}</code> at the DNS host? Only records WrenDNS made or an admin adopted are deleted.
            {:else}Stop publishing <code>{e.name}</code>? The record already published stays at the DNS host.{/if}
          </p>
          <div class="row">
            <button type="button" class="danger" disabled={busy} onclick={() => (asking?.what === 'withdraw' ? act(e.name, 'withdraw', false) : remove(e.name))} data-testid="pn-yes">{asking.what === 'withdraw' ? 'Delete the record' : 'Stop'}</button>
            <button type="button" onclick={() => (asking = null)}>Keep</button>
          </div>
        {:else if admin}
          <div class="row">
            {#if e.source !== 'file'}<button type="button" disabled={busy} onclick={() => edit(d)} data-testid="pn-edit">Change or confirm</button>{/if}
            {#if d.enabled}
              <button type="button" disabled={busy} onclick={() => act(e.name, 'update', true)} data-testid="pn-preview-update">Preview</button>
              <button type="button" disabled={busy} onclick={() => act(e.name, 'update', false)} data-testid="pn-update">Publish now</button>
            {:else}
              <button type="button" disabled={busy} onclick={() => (asking = { name: e.name, what: 'withdraw' })} data-testid="pn-withdraw">Remove the record</button>
            {/if}
            {#if e.source !== 'file'}<button type="button" disabled={busy} onclick={() => (asking = { name: e.name, what: 'delete' })} data-testid="pn-delete">Stop publishing</button>{/if}
          </div>
        {/if}
      </div>
    {:else}
      <p class="empty small" data-testid="pn-none">None: no local name is published.</p>
    {/each}
    {#if admin}<div class="row"><button type="button" disabled={busy} onclick={() => edit(null)} data-testid="pn-add">Publish a name</button></div>{/if}
  {/if}
</section>
