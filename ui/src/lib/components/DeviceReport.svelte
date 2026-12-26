<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: DSC-922 (T42.7, ADR-1226) — what the app on a linked computer last reported. Every value is a claim, so each is
  // in a box of its own that says so. Viewers get the time only: the rest is another call, which the node refuses them.
  import { api, type S } from '../api';
  import { can, isCustomRole } from '../session.svelte';
  import { ago } from '../format';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  let { id, link }: { id: string; link: S['DeviceLinkInfo'] } = $props();

  let report = $state<S['DeviceLinkReport'] | null>(null);
  let error = $state<unknown>(null);
  let open = $state(false);
  const age = (t?: string | null) => (t ? ago(Date.parse(t) / 1000) : '');

  $effect(() => {
    if (!open) return;
    const [i, l] = [id, link.id];
    let on = true;
    // Read again when a newer one came.
    void link.reportedAt;
    api.deviceLinkReport(i, l).then(
      (r) => on && ([report, error] = [r, null]),
      (e) => on && ([report, error] = [null, e]),
    );
    return () => (on = false);
  });

  type Row = [name: string, values: (string | null | undefined)[], since?: string | null];
  const mac = (m: string) => m.replace(/(..)(?=.)/g, '$1:');
  const dns = (state?: string | null, server?: string | null) => [state, server].filter(Boolean).join(', ');
  const rows = $derived.by((): Row[] => {
    const c = report?.claimed;
    if (!c) return [];
    const out: Row[] = [
      ['System', [[c.os?.family, c.os?.version].filter(Boolean).join(' ')]],
      ['App', [c.appVersion]],
      ['Host name', [c.hostName?.value], c.hostName?.since],
      ['Serial number', [c.serial?.value], c.serial?.since],
    ];
    for (const [i, a] of (c.adapters ?? []).entries()) {
      const up = a.up?.value == null ? '' : a.up.value ? 'up' : 'down';
      const own = a.mac?.value ? mac(a.mac.value) + (a.mac.randomised ? ' (made up by the system)' : '') : null;
      const ips = (a.addresses ?? []).map((x) => x.address && x.address + (x.prefixLength == null ? '' : `/${x.prefixLength}`));
      out.push([`Adapter ${i + 1}`, [[a.name, a.kind, up].filter(Boolean).join(', '), own, ...ips], a.since]);
    }
    for (const r of c.resolvers ?? []) {
      const at = r.adapter == null ? '' : ` on adapter ${r.adapter + 1}`;
      out.push(['DNS server', [r.address ?? 'address not told', `${r.source ?? 'unknown'}${at}`], r.since]);
    }
    const e = c.encryptedDns;
    if (e?.os) out.push(['Encrypted DNS of the system', [dns(e.os.state, e.os.server)], e.os.since]);
    for (const b of e?.browsers ?? []) out.push([`Encrypted DNS in ${b.browser ?? 'a browser'}`, [dns(b.state, b.server), b.byPolicy ? 'by policy' : null], b.since]);
    const now = (c.adapters ?? []).flatMap((a) => (a.addresses ?? []).map((x) => x.address));
    const old = report!.addresses.filter((a) => !now.includes(a.address));
    if (old.length) out.push(['Earlier addresses', old.map((a) => `${a.address}, last ${age(a.lastReportedAt)}`)]);
    return out.filter(([, v]) => v.some(Boolean));
  });
</script>

<div class="small" data-testid="device-report">
  <p class="muted">
    The app reported about its computer {age(link.reportedAt)}.<HelpButton id="device-report" />
    {#if can('operator') && !isCustomRole()}<button type="button" class="link small" aria-expanded={open} onclick={() => (open = !open)}>{open ? 'Hide the report' : 'Show the report'}</button>{/if}
  </p>
  {#if open}
    <ErrorNote {error} />
    {#if report}
      <p>Claimed by the Wren app on {link.label}. WrenDNS checks none of it and uses none of it to recognise the computer.</p>
      {#if report.claimed.truncated}<p class="notice">The app sent part of this computer's adapters.</p>{/if}
      <dl>
        {#each rows as [name, values, since], i (i)}
          <dt>{name}<span class="muted"> · claimed{#if since}, since {age(since)}{/if}</span></dt>
          {#each values as v, j (j)}{#if v}<dd title={v}>{v}</dd>{/if}{/each}
        {/each}
      </dl>
    {/if}
  {/if}
</div>

<style>
  dl {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-1) var(--space-2);
    margin: var(--space-1) 0;
  }
  dt {
    flex-basis: 100%;
  }
  dd {
    margin: 0;
    max-width: 100%;
    overflow-wrap: anywhere;
    unicode-bidi: isolate;
    padding: 0 var(--space-2);
    border: 1px dashed var(--border-strong);
    border-radius: var(--radius-sm);
  }
</style>
