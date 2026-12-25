<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: DSC-915 (T36.10e; ADR-1083, ADR-1230) — a location's dynamic DNS, in its drawer: where each public record
  // stands and why, and for an admin the entry (checked first), Publish now and Remove the record. Reading it
  // needs no admin; an address that was not published is shown to admins only (the server leaves it out).
  import { api, type S } from '../api';
  import { can } from '../session.svelte';
  import { poll } from '../poll';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  let { location }: { location: string } = $props();
  type Def = { name: string; provider: string; router?: string; wan?: string; enabled: boolean; ipv4: boolean; ipv6: boolean; ttl: number; debounce_secs: number; min_interval_secs: number };
  const LABEL: Record<string, [string, string]> = {
    off: ['off', 'info'],
    waiting: ['waiting', 'info'],
    published: ['published', 'ok'],
    dry_run: ['dry run', 'warn'],
    refused: ['not published', 'warn'],
    no_read: ['no address', 'warn'],
    not_owned: ['needs an admin', 'warn'],
    failed: ['failed', 'bad'],
  };
  const admin = $derived(can('admin'));
  let list = $state<S['DynamicDnsList'] | null>(null);
  let error = $state<unknown>(null);
  let form = $state<Def | null>(null);
  let checked = $state<{ of: string; change: S['ConfigChange'] } | null>(null);
  let done = $state<S['DynamicDnsResult'] | null>(null);
  let asking = $state<'' | 'withdraw' | 'delete'>('');
  let busy = $state(false);
  let providers = $state<string[]>([]);
  let routers = $state<string[]>([]);
  const entry = $derived(list?.items.find((e) => e.location === location) ?? null);
  const def = $derived(entry ? (entry.definition as unknown as Def) : null);

  const load = () =>
    api
      .dynamicDns()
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
  const edit = () =>
    run(async () => {
      const [p, r] = await Promise.all([api.dnsProviders(), api.routers()]);
      providers = p.items.filter((x) => x.kind !== 'delegated').map((x) => x.name);
      routers = r.items.filter((x) => x.kind !== 'home_assistant').map((x) => x.name);
      checked = done = null;
      form = def ? { ...def } : { name: '', provider: providers[0] ?? '', enabled: true, ipv4: true, ipv6: false, ttl: 60, debounce_secs: 120, min_interval_secs: 60 };
    });
  const body = (f: Def) => ({ ...f, name: f.name.trim().toLowerCase(), router: f.router || undefined, wan: f.wan?.trim() || undefined });
  const save = (dryRun: boolean) =>
    run(async () => {
      if (!form) return;
      const of = JSON.stringify(form);
      const change = await api.putDynamicDns(location, body(form), dryRun);
      if (dryRun) checked = { of, change };
      else form = checked = null;
    });
  const act = (op: 'update' | 'withdraw', dryRun: boolean) =>
    run(async () => {
      asking = '';
      done = await api.dynamicDnsAct(location, op, dryRun);
    });
  const remove = () =>
    run(async () => {
      asking = '';
      done = null;
      await api.deleteDynamicDns(location);
    });
</script>

<h3>Public address (dynamic DNS)<HelpButton id="dynamic-dns" /></h3>
<ErrorNote {error} />
{#if form}
  {@const f = form}
  <form class="stack" onsubmit={(e) => { e.preventDefault(); void save(false); }} data-testid="ddns-form">
    <label>Public name <input class="mono" bind:value={f.name} required maxlength="253" placeholder="wan.example.net" /></label>
    <label>
      DNS provider
      <select bind:value={f.provider} required>{#each providers as p (p)}<option>{p}</option>{/each}</select>
      {#if !providers.length}<span class="muted small">Add one first: <a href="#/settings?tab=dns-providers">Settings, DNS providers</a>.</span>{/if}
    </label>
    <label>
      Router
      <select bind:value={f.router}><option value={undefined}>The only one that can say</option>{#each routers as r (r)}<option>{r}</option>{/each}</select>
    </label>
    <label>WAN interface <input class="mono" bind:value={f.wan} maxlength="32" placeholder="the active one" /></label>
    <label class="check-line"><input type="checkbox" bind:checked={f.ipv4} /> Publish IPv4 (A)</label>
    <label class="check-line"><input type="checkbox" bind:checked={f.ipv6} /> Publish IPv6 (AAAA)</label>
    <label class="check-line"><input type="checkbox" bind:checked={f.enabled} data-testid="ddns-enabled" /> On</label>
    <details>
      <summary>Timing</summary>
      <label>TTL, seconds <input type="number" min="30" max="86400" bind:value={f.ttl} /></label>
      <label>A new address must stand for, seconds <input type="number" min="30" max="3600" bind:value={f.debounce_secs} /></label>
      <label>At most one write in, seconds <input type="number" min="60" max="86400" bind:value={f.min_interval_secs} /></label>
    </details>
    {#if checked}
      <div class="notice small" data-testid="ddns-preview">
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
  {#if list.blocked}<p class="notice warn small" role="status" data-testid="ddns-blocked">Nothing is published now: {list.blocked}</p>{/if}
  {#if entry && def}
    <p class="small"><code>{def.name}</code> through {def.provider}{#if entry.providerDryRun} <span class="badge warn">provider in dry run</span>{/if}</p>
    <ul class="small" data-testid="ddns-records">
      {#each entry.records as r (r.recordType)}
        {@const [text, tone] = LABEL[r.state] ?? [r.state, 'info']}
        <li>
          {r.recordType} <span class="badge {tone}">{text}</span>
          {#if r.publishedAddress}<span class="mono">{r.publishedAddress}</span>{#if r.publishedAt}, {new Date(r.publishedAt * 1000).toLocaleString()}{/if}{/if}
          {#if r.currentAddress && r.currentAddress !== r.publishedAddress}<span class="muted">router says <span class="mono">{r.currentAddress}</span></span>{/if}
          {#if r.reason}<br /><span class="muted">{r.reason}</span>{/if}
        </li>
      {/each}
    </ul>
  {:else}
    <p class="empty small" data-testid="ddns-none">Off: no public name follows this location's WAN address.</p>
  {/if}
  {#if done}
    <ul class="notice small" role="status" data-testid="ddns-done">
      {#each done.records as c (c.recordType)}
        <li>{done.dryRun ? 'Dry run, nothing sent: ' : ''}{c.recordType} {c.action}{c.old?.length ? ` ${c.old.join(', ')}` : ''}{c.new?.length ? ` → ${c.new.join(', ')}` : ''}{c.reason ? `: ${c.reason}` : ''}</li>
      {/each}
    </ul>
  {/if}
  {#if admin && asking}
    <p class="notice warn small" data-testid="ddns-ask">
      {#if asking === 'withdraw'}Delete the public A and AAAA records of <code>{def?.name}</code> at the DNS host? Only records WrenDNS made or an admin adopted are deleted.
      {:else}Stop following the address? The record already published stays at the DNS host.{/if}
    </p>
    <div class="row">
      <button type="button" class="danger" disabled={busy} onclick={() => (asking === 'withdraw' ? act('withdraw', false) : remove())} data-testid="ddns-yes">{asking === 'withdraw' ? 'Delete the record' : 'Stop'}</button>
      <button type="button" onclick={() => (asking = '')}>Keep</button>
    </div>
  {:else if admin}
    <div class="row">
      {#if entry?.source !== 'file'}<button type="button" disabled={busy} onclick={edit} data-testid="ddns-edit">{entry ? 'Change' : 'Set up'}</button>{/if}
      {#if def?.enabled}
        <button type="button" disabled={busy} onclick={() => act('update', true)} data-testid="ddns-preview-update">Preview</button>
        <button type="button" disabled={busy} onclick={() => act('update', false)} data-testid="ddns-update">Publish now</button>
      {:else if def}
        <button type="button" disabled={busy} onclick={() => (asking = 'withdraw')} data-testid="ddns-withdraw">Remove the record</button>
      {/if}
      {#if entry && entry.source !== 'file'}<button type="button" disabled={busy} onclick={() => (asking = 'delete')} data-testid="ddns-delete">Stop following</button>{/if}
    </div>
  {/if}
{/if}
