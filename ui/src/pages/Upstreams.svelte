<script lang="ts">
  // REQ: API-005 — upstream servers: live health (circuit breaker), traffic, latency.
  import { api, type S } from '../lib/api';
  import { ms, num, pct } from '../lib/format';
  import { poll } from '../lib/poll';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import BreakerBadge from '../lib/components/BreakerBadge.svelte';
  import HelpButton from '../lib/components/HelpButton.svelte';
  import TuningSettings from '../lib/components/TuningSettings.svelte';
  import OwnFetchesCard from '../lib/components/OwnFetchesCard.svelte';
  import ShareBar from '../lib/components/ShareBar.svelte';
  import { currentMode } from '../lib/mode.svelte';
  import { href } from '../lib/router.svelte';
  import ConfigEditor, { type Field } from '../lib/components/ConfigEditor.svelte';
  import LatencyHeatmap from '../lib/components/LatencyHeatmap.svelte';
  import UpstreamPicker from '../lib/components/UpstreamPicker.svelte';
  import { ensureUiData, patchFields, uiData } from '../lib/ui-data.svelte';

  // REQ: DNS-909 (T40.8) — the local copy of the root zone in words; anything but `active` means
  // the root servers are asked as usual.
  function rootCopyText(c: S['RootCopyStatus']): string {
    if (c.state === 'active') return `Root zone copy in use (serial ${c.serial}), ${num(c.answers)} answered from it`;
    if (c.state === 'loading') return 'Fetching the root zone copy';
    const what = c.state === 'expired' ? 'The root zone copy is too old' : 'No root zone copy';
    return `${what}: the root servers are asked as usual${c.lastError ? ` (${c.lastError})` : ''}`;
  }
  $effect(() => { ensureUiData(); });

  let upstreams = $state<S['UpstreamInfo'][]>([]);
  let latency = $state<S['LatencyRow'][]>([]);
  // REQ: OBS-019 — what the upstreams' answers said, per node.
  let checks = $state<S['UpstreamChecks'][]>([]);
  // REQ: API-002 (T24.36) — where each upstream is defined: the config files, the API or UI (the
  // picker, the form, a Pi-hole import), or both (the API's overrides the file's).
  let origins = $state<Map<string, string>>(new Map());
  const originLabel: Record<string, string> = {
    file: 'config file',
    added: 'added through the API or UI',
    override: 'API or UI, overriding the config file',
  };
  let error = $state<unknown>(null);

  $effect(() =>
    poll(async () => {
      try {
        const [u, l, c, o] = await Promise.all([
          api.upstreams(),
          api.latency('upstream'),
          api.upstreamChecks().catch(() => ({ items: [] as S['UpstreamChecks'][] })),
          api.configEntries('upstream').catch(() => ({ items: [] as S['ConfigEntry'][] })),
        ]);
        upstreams = u.items;
        latency = l.items;
        checks = c.items;
        origins = new Map(o.items.map((e) => [e.name, e.source]));
        error = null;
      } catch (e) {
        error = e;
      }
    }, 10000),
  );

  const byKey = $derived(new Map(latency.map((r) => [r.key, r])));
  const advanced = $derived(currentMode() === 'advanced');
  const totalRequests = $derived(upstreams.reduce((a, u) => a + u.requests, 0));

  // REQ: UPS-006, OBS-011 — what the failures were, which says what to fix: timeouts point at
  // the path, network errors at the connection, SERVFAIL at the domain asked about.
  const failureKinds: [keyof S['FailureKinds'], string][] = [
    ['timeout', 'timeouts'],
    ['network', 'connection errors'],
    ['badResponse', 'bad replies'],
    ['unresolved', 'name not resolved'],
    ['servfail', 'SERVFAIL'],
    ['refused', 'REFUSED'],
    ['otherRcode', 'other errors'],
  ];
  const breakdown = (u: S['UpstreamInfo']) =>
    failureKinds
      .filter(([k]) => u.failuresByKind[k] > 0)
      .map(([k, label]) => `${num(u.failuresByKind[k])} ${label}`)
      .join(' · ');

  // REQ: API-002 (T7.5) — add and change upstreams and upstream groups here.
  // REQ: API-014 (T24.16, ADR-926) — an address that runs a program (exec://, unix://) is an
  // admin's, and so is any change to an upstream that keeps a credential (its headers, its
  // arguments or a password in its address): the entry's `redacted` paths say which it keeps.
  const isProgram = (u: unknown) => /^(exec|unix):\/\//i.test(String(u ?? '').trim());
  // Set in the entry, not an empty string, `[]` or `{}` (the server's `normalized`).
  const filled = (v: unknown) =>
    v !== undefined && v !== null && v !== '' && !(Array.isArray(v) && v.length === 0) &&
    !(typeof v === 'object' && !Array.isArray(v) && Object.keys(v as object).length === 0);
  // The server's holds_credential: a redacted path, a credential file (tls_client_key), or a stored
  // reference (`*_ref`, `*_refs`, such as header_refs). The redacted paths alone miss the last two.
  const keepsCredential = (d: Record<string, unknown>, redacted: string[]) =>
    redacted.length > 0 || filled(d.tls_client_key) || Object.keys(d).some((k) => /_refs?$/.test(k) && filled(d[k]));
  // ADR-926 §1: a draft holds only when it switches to a program address or changes its arguments.
  // A saved program entry that is only re-weighted or re-timed is the operator's to change.
  const programDraft = (d: Record<string, unknown>, saved: Record<string, unknown> | null) => {
    if (!isProgram(d.url)) return false;
    if (!saved) return true;
    const args = (v: unknown) => (filled(v) ? JSON.stringify(v) : 'null');
    return String(saved.url ?? '').trim() !== String(d.url ?? '').trim() || args(saved.args) !== args(d.args);
  };
  // REQ: UPS-013 (T24.31, ADR-997) — this node's own addresses (and the networks they are in) for
  // the `source` field. They differ per node, so a shared upstream names a network.
  let nodeAddrs = $state<S['NodeAddress'][]>([]);
  $effect(() => {
    api.info().then((i) => (nodeAddrs = i.addresses ?? [])).catch(() => {});
  });
  const sourceSuggestions = $derived([
    ...new Set([...nodeAddrs.map((a) => a.network), ...nodeAddrs.map((a) => a.address)]),
  ]);
  // REQ: DNS-012, DNS-902 (T40.1) — static field metadata served from `/data/ui-data.json` (ADR-1020 amendment);
  // recursive options appear only for recursive:// addresses.
  const isRecursive = (v: Record<string, unknown>) => String(v.url ?? '').trim().toLowerCase().startsWith('recursive:');
  const upstreamFields = $derived<Field[]>(
    patchFields(
      uiData.pageFields.upstream,
      {
        url: { admin: (d, r) => keepsCredential(d, r) || isProgram(d.url) },
        tls_server_name: { admin: keepsCredential },
        source: { suggest: sourceSuggestions },
      },
      (f) => (f.key.startsWith('recursive.') ? { showIf: isRecursive } : undefined),
    ),
  );
  const names = $derived(upstreams.map((u) => u.name).filter((n) => !n.startsWith('forward:')));
  const groupFields = $derived<Field[]>(
    patchFields(uiData.pageFields.upstreamGroup, {
      members: { options: names },
    }),
  );
  const results: [keyof S['UpstreamQuality'], string, string][] = [
    ['same', 'same', ''],
    ['differentAddresses', 'other addresses', 'Both had addresses, none in common: CDNs and geo-DNS answer per resolver, usually harmless.'],
    ['differentRcode', 'other response', 'A different response code (SERVFAIL, REFUSED, ...).'],
    ['filtered', 'filtered', 'One had addresses, the other none or only 0.0.0.0/loopback: one of them filters this name.'],
    ['unanswered', 'no second answer', 'The second upstream didn’t answer.'],
  ];
  const resultLabel: Record<string, string> = {
    different_addresses: 'other addresses',
    different_rcode: 'other response',
    filtered: 'filtered',
  };
  const opinions = (q: S['UpstreamQuality']) => results.reduce((n, [k]) => n + (q[k] as number), 0);
  const multiNode = $derived(checks.length > 1);
  const anyQuality = $derived(checks.some((c) => c.upstreams.length > 0));
  let picker = $state<{ refresh: () => Promise<void> }>();
  const reload = async () => {
    void picker?.refresh();
    upstreams = (await api.upstreams()).items;
    origins = new Map((await api.configEntries('upstream')).items.map((e) => [e.name, e.source]));
  };
  // REQ: API-002 (T9.12) — ask the draft upstream before saving it.
  const tryUpstream = {
    label: 'Test it',
    run: async (b: Record<string, unknown>) => {
      const r = await api.checkUpstream(b);
      return r.ok
        ? { ok: true, text: `Works: ${r.detail} in ${r.elapsedMs} ms.` }
        : { ok: false, text: `Doesn't work: ${r.error ?? r.detail}` };
    },
  };
  // REQ: OBS-030 — the upstream whose answer times the heatmap shows.
  let latencyOf = $state('');
  // REQ: UPS-004 (T24.36) — the page opens on the simple view (tick the providers); Advanced is the
  // technical list and forms. Both stay mounted, so switching never drops what is typed in either.
  type View = 'simple' | 'advanced';
  const stored = (): View => {
    try {
      return localStorage.getItem('upstreams-view') === 'advanced' ? 'advanced' : 'simple';
    } catch {
      return 'simple';
    }
  };
  let view = $state<View>(stored());
  const setView = (v: View) => {
    view = v;
    try {
      localStorage.setItem('upstreams-view', v);
    } catch {
      // The choice just isn't remembered.
    }
  };
</script>

<div class="page">
  <h1>Upstreams<HelpButton id="upstreams" /></h1>
  <div class="seg view-tabs" role="tablist" aria-label="Upstreams view">
    <button role="tab" aria-selected={view === 'simple'} onclick={() => setView('simple')} data-testid="view-simple">Simple</button>
    <button role="tab" aria-selected={view === 'advanced'} onclick={() => setView('advanced')} data-testid="view-advanced">Advanced</button>
  </div>
  <ErrorNote {error} />
  <div hidden={view !== 'simple'} data-testid="upstreams-simple">
    <UpstreamPicker bind:this={picker} onchanged={reload} onadvanced={() => setView('advanced')} />
  </div>
  <section class="card">
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Upstream</th><th>Groups</th><th>Health<HelpButton id="upstream-health" /></th><th class="num">Requests</th><th class="num">Failures</th>
            {#if advanced}<th class="num">Smoothed</th>{/if}<th class="num">p50</th>{#if advanced}<th class="num">p99</th>{/if}
          </tr>
        </thead>
        <tbody>
          {#each upstreams as u (u.id)}
            {@const l = byKey.get(u.name)}
            <tr>
              <td><strong>{u.name}</strong>{#if advanced}<div class="muted small mono">{u.endpoint}</div>{/if}
                {#if origins.get(u.name)}<div class="muted small" data-testid="upstream-origin">defined in: {originLabel[origins.get(u.name) ?? ''] ?? origins.get(u.name)}</div>{/if}
                {#if u.source}<div class="muted small" data-testid="upstream-source">from {u.source}</div>{/if}
                {#if u.sourceProblem}<div class="small bad-text" data-testid="upstream-source-problem">{u.sourceProblem}</div>{/if}
                <!-- REQ: DNS-909 (T40.8) — this node's local copy of the root zone. -->
                {#if u.rootCopy}<div class="small {u.rootCopy.state === 'active' || u.rootCopy.state === 'loading' ? 'muted' : 'warn'}" data-testid="upstream-root-copy" data-state={u.rootCopy.state}>{rootCopyText(u.rootCopy)}<HelpButton id="root-copy" /></div>{/if}</td>
              <td>{u.groups.join(', ')}</td>
              <td><BreakerBadge value={u.breaker} />{#if u.routeProblem}<div class="small warn" data-testid="route-problem">{u.routeProblem}<HelpButton id="upstream-route" /></div>{/if}</td>
              <td class="num">{num(u.requests)}<ShareBar value={totalRequests ? (u.requests / totalRequests) * 100 : 0} color="--s-forwarded" label="share of all upstream requests" /></td>
              <td class="num">{num(u.failures)} <span class="muted small">({pct(u.requests ? (u.failures / u.requests) * 100 : 0)})</span><ShareBar value={u.requests ? (u.failures / u.requests) * 100 : 0} color="--s-blocked" label="failure rate" />
                {#if u.failures > 0}<div class="muted small">{breakdown(u)}</div>{/if}</td>
              {#if advanced}<td class="num">{ms(u.latencyEwmaMs)}</td>{/if}
              <td class="num">{ms(l?.p50Ms)}</td>
              {#if advanced}<td class="num">{ms(l?.p99Ms)}</td>{/if}
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  </section>
  <p class="muted small">
    Health: <strong>Healthy</strong> = answering, <strong>Benched</strong> = stopped asking it after
    failures, <strong>Probing</strong> = a trial query is checking whether it has recovered.
    Percentiles cover this hour. Hover a badge for the circuit breaker's own word.
  </p>
  <!-- REQ: OBS-030 (ADR-130) — one upstream's answer times as a shape over time. -->
  {#if upstreams.length}
    <section class="card" data-testid="upstream-latency">
      <div class="card-head">
        <h2>Answer time over time<HelpButton id="latency-heatmap" /></h2>
        <span class="pill-field bare">
          <select bind:value={latencyOf} aria-label="Upstream">
            {#each upstreams as u (u.id)}<option value={u.name}>{u.name}</option>{/each}
          </select>
        </span>
      </div>
      {#key latencyOf}<LatencyHeatmap by="upstream" upstream={latencyOf || upstreams[0].name} testid="upstream-latency-heatmap" />{/key}
    </section>
  {/if}
  <!-- REQ: OBS-019 (ADR-108) — are the upstreams telling the truth? -->
  <section class="card" data-testid="upstream-quality">
    <h2>Answer quality<HelpButton id="upstream-checks" /></h2>
    <!-- REQ: OBS-019 (T27.5, ADR-1007) — second opinions' sampling and reference group. -->
    <TuningSettings which="upstream_check" />
    {#if !anyQuality}
      <p class="empty">Nothing to show yet: DNSSEC verdicts and error codes appear as upstreams answer.</p>
    {:else}
      <div class="table-wrap">
        <table class="compact">
          <thead>
            <tr>
              {#if multiNode}<th>Node</th>{/if}<th>Upstream</th><th>Second opinions</th><th>DNSSEC</th><th>Error codes (EDE)</th>
            </tr>
          </thead>
          <tbody>
            {#each checks as c (c.node ?? '')}
              {#each c.upstreams as q (q.upstream)}
                <tr>
                  {#if multiNode}<td>{c.node ?? ''}</td>{/if}
                  <td><strong>{q.upstream}</strong></td>
                  <td class="small">
                    {#if opinions(q) === 0}<span class="muted">–</span>{/if}
                    {#each results as [k, label, tip] (k)}
                      {#if (q[k] as number) > 0}<span class="chip" class:bad={k === 'filtered'} title={tip}>{num(q[k] as number)} {label}</span>{/if}
                    {/each}
                  </td>
                  <td class="small">
                    {#if q.dnssecSecure + q.dnssecInsecure + q.dnssecBogus + q.dnssecIndeterminate === 0}<span class="muted">–</span>
                    {:else}{num(q.dnssecSecure)} secure · {num(q.dnssecInsecure)} unsigned{#if q.dnssecBogus} · <span class="bad-text">{num(q.dnssecBogus)} bogus</span>{/if}{#if q.dnssecIndeterminate} · {num(q.dnssecIndeterminate)} undecided{/if}{/if}
                  </td>
                  <td class="small">
                    {#if q.ede.length === 0}<span class="muted">none</span>{/if}
                    {#each q.ede as e (e.code)}<span class="chip" class:bad={e.code >= 15 && e.code <= 17}>{e.code} {e.name}: {num(e.count)}</span>{/each}
                  </td>
                </tr>
              {/each}
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
    {#if checks.length && !checks.some((c) => c.enabled)}
      <p class="muted small">
        Second opinions are off. With <code>[upstream_check] sample_every = 1000</code>, one forwarded question in 1,000 is
        asked again of another upstream and the answers compared (that upstream sees those names).
      </p>
    {/if}
    {#each checks.filter((c) => c.recent.length) as c (c.node ?? '')}
      <h3 class="small">Latest disagreements{#if multiNode}{' '}on {c.node}{/if}</h3>
      <ul class="disagreements small">
        {#each c.recent.slice(0, 10) as d (`${d.at}|${d.name}`)}
          <li>
            <span class="mono">{d.name}</span> {d.qtype} · <strong>{d.upstream}</strong>: {d.answer} · <strong>{d.reference}</strong>: {d.referenceAnswer}
            <span class="chip" class:bad={d.result === 'filtered'}>{resultLabel[d.result] ?? d.result}</span>
          </li>
        {/each}
      </ul>
    {/each}
  </section>
  <!-- REQ: UPS-009 (T26.8) — whether the node's own downloads skip its own block lists. -->
  <OwnFetchesCard />
  <div hidden={view !== 'advanced'} data-testid="upstreams-advanced">
  <ConfigEditor kind="upstream" path="upstreams" title="Upstream servers" noun="upstream" fields={upstreamFields}
    summary={(d) => String(d.url ?? '')} onchanged={reload} formAction={tryUpstream}
    adminOnly={(d, saved) => (programDraft(d, saved) ? 'Only an admin can set an address that runs a program (exec:// or unix://).' : null)} />
  <ConfigEditor kind="upstream_group" path="upstream-groups" title="Upstream groups" noun="upstream group" fields={groupFields}
    summary={(d) => `${String(d.strategy ?? 'failover')}: ${((d.members as string[]) ?? []).join(', ')}`} onchanged={reload} />
  </div>
  <p class="muted small">
    To send one domain to a different server (a work network, your router), add a forwarded domain on the
    <a href={href('/local-dns')}>Names on your network</a> page.<HelpButton id="routes" />
  </p>
</div>

<style>
  /* REQ: UI-*, T33.6 — the global .seg (no clipping, so the focus ring shows); selected is sky-soft. */
  .view-tabs {
    justify-self: start;
    margin: var(--space-1) 0 var(--space-2);
  }
  .chip {
    display: inline-block;
    padding: 0 6px;
    margin: 1px 4px 1px 0;
    border-radius: var(--radius-full);
    background: var(--surface-2);
    white-space: nowrap;
  }
  .chip.bad,
  .bad-text {
    color: var(--bad);
    font-weight: 600;
  }
  .disagreements {
    margin: 4px 0 0;
    padding-left: 18px;
  }
</style>
