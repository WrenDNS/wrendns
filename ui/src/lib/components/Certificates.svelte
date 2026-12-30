<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: CLD-903, CLD-920 (T36.10d; ADR-1082, ADR-1232) — the certificates the cluster gets for its own names from Let's
  // Encrypt: one entry for a location (its wildcard and base) or for the cluster, with where each stands. An admin
  // adds one (checked first), starts a renewal, or stops it. A location that got other names orders nothing until an
  // admin confirms them here. No key is shown or offered here: the API never gives one.
  import { api, type S } from '../api';
  import { can } from '../session.svelte';
  import { poll } from '../poll';
  import CompanionCertName from './CompanionCertName.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  type Def = { name: string; names?: string[]; provider: string; agree_terms: boolean; enabled: boolean; staging: boolean };
  type Form = Omit<Def, 'names'> & { names: string; confirmed?: string[]; isNew: boolean };
  const admin = $derived(can('admin'));
  let list = $state<S['CertificateList'] | null>(null);
  let error = $state<unknown>(null);
  let form = $state<Form | null>(null);
  let checked = $state<{ of: string; change: S['ConfigChange'] } | null>(null);
  let done = $state<{ name: string; result: S['CertificateRenewal'] } | null>(null);
  let asking = $state<string | null>(null);
  let clearing = $state<string | null>(null);
  let busy = $state(false);
  let providers = $state<string[]>([]);
  let slugs = $state<string[]>([]);
  const defOf = (e: S['CertificateEntry']) => e.definition as unknown as Def;
  const day = (t?: number | null) => (t ? new Date(t * 1000).toLocaleDateString() : '');
  const WORDS: Record<string, string> = { off: 'off', waiting: 'not ordered yet', ordering: 'being ordered', valid: 'valid', test: 'test certificate, trusted by nothing', failed: 'the last order failed', ended: 'ended' };

  const load = () =>
    api
      .certificates()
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
      const [p, l] = await Promise.all([api.dnsProviders(), api.locations()]);
      providers = p.items.map((x) => x.name);
      const taken = list?.items.map((x) => x.name) ?? [];
      slugs = [...l.items.map((x) => x.slug), 'cluster'].filter((x) => d?.name === x || !taken.includes(x));
      checked = done = asking = null;
      form = d ? { ...d, names: (d.names ?? []).join('\n'), confirmed: d.names, isNew: false } : { isNew: true, name: slugs[0] ?? '', names: '', provider: providers[0] ?? '', agree_terms: false, enabled: true, staging: true };
    });
  const save = (dryRun: boolean) =>
    run(async () => {
      if (!form) return;
      const of = JSON.stringify(form);
      const { name, provider, agree_terms, enabled, staging } = form;
      // A location's names are the confirmed ones, or for a new entry those that the check showed.
      const shown = (checked?.of === of ? (checked.change.after as unknown as Def | null)?.names : undefined) ?? form.confirmed;
      const names = name === 'cluster' ? form.names.split(/[\s,]+/).filter(Boolean) : shown?.length ? shown : undefined;
      const change = await api.putCertificate(name, { provider, agree_terms, enabled, staging, names }, dryRun);
      if (dryRun) checked = { of, change };
      else form = checked = null;
    });
  const renew = (name: string, dryRun: boolean) =>
    run(async () => {
      asking = null;
      done = { name, result: await api.renewCertificate(name, dryRun) };
    });
  const clearCount = (name: string) =>
    run(async () => {
      clearing = done = null;
      await api.clearCertificateCount(name);
    });
  const confirm = (d: Def, names: string[]) => run(() => api.putCertificate(d.name, { ...d, names }));
  const remove = (name: string) =>
    run(async () => {
      asking = done = null;
      await api.deleteCertificate(name);
    });
</script>

<section class="card" data-testid="certificates">
  <h2>Certificates<HelpButton id="certificates" /></h2>
  <p class="muted small">Certificates from Let's Encrypt for your own names, ordered and renewed by itself. Encrypted DNS listeners can use them (Settings, System, Listeners).</p>
  <ErrorNote {error} />
  {#if form}
    {@const f = form}
    <form class="stack" onsubmit={(e) => { e.preventDefault(); void save(false); }} data-testid="cert-form">
      <p class="notice warn small">The names in a certificate are public for ever, in the certificate logs.</p>
      <label>
        For
        <select bind:value={f.name} disabled={!f.isNew} required>{#each slugs as s (s)}<option value={s}>{s === 'cluster' ? 'the cluster (names you write)' : `the location ${s}`}</option>{/each}</select>
      </label>
      {#if f.name === 'cluster'}<label>Names, one on each line <textarea class="mono" rows="3" bind:value={f.names} required placeholder="dns.example.net"></textarea></label><CompanionCertName bind:names={f.names} />{/if}
      <label>
        DNS provider that proves the domain is yours
        <select bind:value={f.provider} required>{#each providers as p (p)}<option>{p}</option>{/each}</select>
        {#if !providers.length}<span class="muted small">Add one first: <a href="#/settings?tab=dns-providers">Settings, DNS providers</a>.</span>{/if}
      </label>
      <label class="check-line"><input type="checkbox" bind:checked={f.staging} /> Test certificates (nothing trusts them; for the first try)</label>
      <label class="check-line"><input type="checkbox" bind:checked={f.enabled} /> On</label>
      <label class="check-line"><input type="checkbox" bind:checked={f.agree_terms} /> <span>I agree to the <a href="https://letsencrypt.org/repository/" target="_blank" rel="noreferrer">Let's Encrypt subscriber agreement</a></span></label>
      {#if checked}
        <div class="notice small" data-testid="cert-preview">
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
    {#if list.blocked}<p class="notice warn small" role="status" data-testid="cert-blocked">Nothing is ordered now: {list.blocked}</p>{/if}
    {#each list.items as e (e.name)}
      {@const d = defOf(e)}
      {@const s = e.state}
      <div class="stack" data-testid="cert-entry">
        <p class="small">
          <strong>{e.name}</strong> through {d.provider}
          <span class="badge" class:ok={s?.state === 'valid'} class:warn={s && ['test', 'failed'].includes(s.state)} class:err={s?.state === 'ended'} data-testid="cert-state">{s ? (WORDS[s.state] ?? s.state) : 'not known'}</span>
        </p>
        <p class="small mono">{e.names.join(', ')}</p>
        {#if e.newNames?.length}
          <div class="notice warn small" data-testid="cert-unconfirmed">
            <p>
              The location's names are <b class="mono">{e.newNames.join(', ')}</b> now.
              {#if e.names.length}They are not ordered until an admin confirms them; the certificate stays for the names above.{:else}Nothing is ordered until an admin confirms them.{/if}
              They then are public for ever, in the certificate logs.
            </p>
            {#if e.source === 'file'}<p>The entry is in a configuration file: set its <code>names</code> there.</p>
            {:else if admin}<button type="button" disabled={busy} onclick={() => confirm(d, e.newNames ?? [])} data-testid="cert-confirm">Confirm these names</button>{/if}
          </div>
        {/if}
        {#if s?.notAfter}<p class="small">Until {day(s.notAfter)}{#if s.renewAt}, renewed from {day(s.renewAt)}{/if}.</p>{/if}
        {#if s?.waits}<p class="notice warn small" data-testid="cert-waits">Nothing is ordered: {s.waits}.</p>{/if}
        {#if s?.reason}<p class="notice warn small" data-testid="cert-reason">{s.reason}{#if s.nextTry} Tried again on {day(s.nextTry)}.{/if}{#if s.notAfter} The certificate in use stays in use.{/if}</p>{/if}
        {#if s?.countUnreadable}
          <div class="notice warn small" data-testid="cert-count">
            <p>The count of this week's orders can't be read, so nothing is ordered.</p>
            {#if admin && clearing === e.name}
              <p>Clear it? WrenDNS then counts from zero. Let's Encrypt's own limit, 5 for the same names in 7 days, still applies.</p>
              <div class="row">
                <button type="button" class="danger" disabled={busy} onclick={() => clearCount(e.name)} data-testid="cert-count-yes">Clear</button>
                <button type="button" onclick={() => (clearing = null)}>Keep</button>
              </div>
            {:else if admin}<button type="button" disabled={busy} onclick={() => (clearing = e.name)} data-testid="cert-count-clear">Clear the count</button>{/if}
          </div>
        {/if}
        <p class="muted small">{e.listeners?.length ? `Used on this node by ${e.listeners.join(', ')}` : 'No listener of this node uses it.'}</p>
        {#if done?.name === e.name}
          <p class="notice small" role="status" data-testid="cert-done">
            {#if done.result.dryRun}Dry run, nothing ordered: a {done.result.staging ? 'test ' : ''}certificate could be ordered now for {done.result.names.join(' and ')}.{:else}Started. It takes some minutes; this card shows how it ended.{/if}
          </p>
        {/if}
        {#if admin && asking === e.name}
          <p class="notice warn small" data-testid="cert-ask">Stop renewing the certificate <code>{e.name}</code>? Listeners that use it serve it until it ends.</p>
          <div class="row">
            <button type="button" class="danger" disabled={busy} onclick={() => remove(e.name)} data-testid="cert-yes">Stop</button>
            <button type="button" onclick={() => (asking = null)}>Keep</button>
          </div>
        {:else if admin}
          <div class="row">
            {#if e.source !== 'file'}<button type="button" disabled={busy} onclick={() => edit(d)} data-testid="cert-edit">Change</button>{/if}
            {#if d.enabled}
              <button type="button" disabled={busy} onclick={() => renew(e.name, true)} data-testid="cert-try">Preview</button>
              <button type="button" disabled={busy || s?.state === 'ordering'} onclick={() => renew(e.name, false)} data-testid="cert-renew">Renew now</button>
            {/if}
            {#if e.source !== 'file'}<button type="button" disabled={busy} onclick={() => (asking = e.name)} data-testid="cert-delete">Stop renewing</button>{/if}
          </div>
        {/if}
      </div>
    {:else}
      <p class="empty small" data-testid="cert-none">None: no certificate is ordered.</p>
    {/each}
    {#if admin}<div class="row"><button type="button" disabled={busy} onclick={() => edit(null)} data-testid="cert-add">Add a certificate</button></div>{/if}
  {/if}
</section>
