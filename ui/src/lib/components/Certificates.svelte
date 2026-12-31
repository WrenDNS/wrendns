<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: CLD-903, CLD-920 (T36.10d; ADR-1082, ADR-1232) — the certificates the cluster gets for its own names from Let's
  // Encrypt: one entry for a location (its wildcard and base) or for the cluster, with where each stands. An admin
  // adds one (checked first), starts a renewal, or stops it. A location that got other names orders nothing until an
  // admin confirms them here. No key is shown or offered here: the API never gives one.
  import { api, ApiError, type PasswordKept, type S } from '../api';
  import { day as dayMonth } from '../companion-names';
  import { can } from '../session.svelte';
  import { poll } from '../poll';
  import CompanionCertName from './CompanionCertName.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';
  import SignInAgain from './SignInAgain.svelte';
  import CertDetail from './CertDetail.svelte';
  import { ensureUiData, uiData } from '../ui-data.svelte';
  import { onDestroy } from 'svelte';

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

  // REQ: API-918 (design companion-certificates, section 10) - the entry `_companions` and what was issued for it.
  const COMPANIONS = '_companions';
  const own = $derived(list?.items.filter((e) => e.name !== COMPANIONS) ?? []);
  const theirs = $derived(list?.items.find((e) => e.name === COMPANIONS));
  let revoking = $state<string | null>(null);
  let revoked = $state('');
  let again = $state<(() => Promise<void>) | null>(null);
  const keep: PasswordKept = {};
  onDestroy(() => (keep.password = undefined));
  async function revoke(name: string) {
    busy = true;
    error = again = null;
    try {
      await api.revokeCompanionCertificate(name, keep);
      revoking = null;
      revoked = name;
      await load();
    } catch (e) {
      if (e instanceof ApiError && e.code === 'reauth_required') again = () => revoke(name);
      else error = e;
    } finally {
      busy = false;
    }
  }
  const nameState: Record<string, string> = { valid: 'valid', being_revoked: 'being revoked', revoked: 'revoked', waiting: 'waits', ordering: 'being ordered', failed: 'the last order failed' };

  const load = () =>
    api
      .certificates()
      .then((r) => (list = r))
      .catch((e) => (error = e));
  $effect(() => poll(load, 15_000));
  $effect(() => void ensureUiData());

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
      if (d?.name === COMPANIONS) slugs = [COMPANIONS];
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
      {#if f.name === COMPANIONS}<p><strong>Companions' certificates</strong></p>
      {:else}
        <label>
          For
          <select bind:value={f.name} disabled={!f.isNew} required>{#each slugs as s (s)}<option value={s}>{s === 'cluster' ? 'the cluster (names you write)' : `the location ${s}`}</option>{/each}</select>
        </label>
      {/if}
      {#if f.name === 'cluster'}<label>Names, one on each line <textarea class="mono" rows="3" bind:value={f.names} required placeholder="dns.example.net"></textarea></label><CompanionCertName bind:names={f.names} />{/if}
      <label>
        DNS provider that proves the domain is yours
        <select bind:value={f.provider} required>{#each providers as p (p)}<option>{p}</option>{/each}</select>
        {#if !providers.length}<span class="muted small">Add one first: <a href="#/settings?tab=dns-providers">Settings, DNS providers</a>.</span>{/if}
      </label>
      {#if f.name !== COMPANIONS}<label class="check-line"><input type="checkbox" bind:checked={f.staging} /> Test certificates (nothing trusts them; for the first try)</label>{/if}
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
    {#each own as e (e.name)}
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
      {#if !theirs && !list.companions?.names?.length}<p class="empty small" data-testid="cert-none">None: no certificate is ordered.</p>{/if}
    {/each}
    {#if admin}<div class="row"><button type="button" disabled={busy} onclick={() => edit(null)} data-testid="cert-add">Add a certificate</button></div>{/if}
    {#if theirs || list.companions}
      {@const info = list.companions}
      <div class="stack" data-testid="cert-companions">
        <h3>Companions<HelpButton id="companion-certificates" /></h3>
        {#if again}<SignInAgain testId="cert-reauth" passwordTestId="cert-reauth-password" codeTestId="cert-reauth-code" onDone={(p) => ((keep.password = p), again?.())} onCancel={() => (again = null)} />{/if}
        {#if revoked}<p class="notice small" role="status">The certificate for <code>{revoked}</code> is being revoked.</p>{/if}
        {#each info?.names ?? [] as n (n.name)}
          <div class="stack" data-testid="cert-companion">
            <p class="small">
              <strong class="mono">{n.name}</strong>
              <span class="badge" class:ok={n.state === 'valid'} class:warn={n.state !== 'valid'}>{nameState[n.state] ?? n.state}</span>
              {#if n.notAfter}until {dayMonth(n.notAfter)}{/if} ·
              {#if n.grant}<a href="#/settings?tab=companions">{n.grant}</a>{:else}removed{/if}
              {#if admin && n.notAfter && n.state !== 'being_revoked' && n.state !== 'revoked' && revoking !== n.name}
                <button type="button" class="link small" disabled={busy} onclick={() => ((revoking = n.name), (revoked = ''))} aria-label={`Revoke ${n.name}`} data-testid="cert-revoke">Revoke</button>
              {/if}
            </p>
            {#if n.detail}<div class="notice warn small"><CertDetail detail={n.detail} /></div>{/if}
            {#if revoking === n.name}
              <div class="notice warn small" role="alert" data-testid="cert-revoke-ask">
                <p>Revoke the certificate for <code>{n.name}</code>? {uiData.companionNames.cert?.revokeNow}{#if n.grant}{' '}{uiData.companionNames.cert?.revokeNewKey}{/if} {uiData.companionNames.cert?.revoke}{#if theirs?.state?.waits} {uiData.companionNames.cert?.restored}{/if}</p>
                <div class="row">
                  <button type="button" class="danger" disabled={busy} onclick={() => revoke(n.name)} data-testid="cert-revoke-yes">Revoke</button>
                  <button type="button" onclick={() => (revoking = null)}>Keep</button>
                </div>
              </div>
            {/if}
          </div>
        {/each}
        {#if theirs}
          {@const d = defOf(theirs)}
          <p class="small" data-testid="cert-companions-entry">
            Through {d.provider}
            <span class="badge" class:ok={theirs.state?.state === 'on'}>{theirs.state?.state ?? 'not known'}</span>
            {#if info}<span data-testid="cert-companions-orders">{info.orders} of {info.maxOrders} orders in 7 days</span>{/if}
          </p>
          {#if theirs.state?.reason}<p class="notice warn small">{theirs.state.reason}</p>{/if}
          {#if theirs.state?.waits}<p class="notice warn small">Nothing is ordered: {theirs.state.waits}.</p>{/if}
          {#if info?.account}<p class="muted small">Account, for a CAA record: <code>{info.account}</code></p>{/if}
          {#if admin && asking === theirs.name}
            <p class="notice warn small" data-testid="cert-companions-ask">Stop ordering certificates for companions? Nothing is renewed; the certificates in use stay until they end.</p>
            <div class="row">
              <button type="button" class="danger" disabled={busy} onclick={() => remove(COMPANIONS)} data-testid="cert-companions-yes">Stop</button>
              <button type="button" onclick={() => (asking = null)}>Keep</button>
            </div>
          {:else if admin && theirs.source !== 'file'}
            <div class="row">
              <button type="button" disabled={busy} onclick={() => edit(d)} data-testid="cert-companions-edit">Change</button>
              <button type="button" disabled={busy} onclick={() => (asking = theirs.name)} data-testid="cert-companions-delete">Stop renewing</button>
            </div>
          {/if}
        {/if}
      </div>
    {/if}
  {/if}
</section>
