<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-909, API-907 (T42.4, ADR-1123, ADR-1222) — the links of one configured device: make a link for a profile
  // on the computer, confirm it with the fingerprint from the computer's screen, remove or revoke it. The link string is
  // on the page once and leaves with the panel. What the app claims is set apart from what the node saw.
  import { api, ApiError, type S } from '../api';
  import { ago } from '../format';
  import CopyBox from './CopyBox.svelte';
  import DeviceReport from './DeviceReport.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  let { id, name, matches, fixed, editable, canChange, onmatched }: { id: string; name: string; matches: string[]; fixed: string[]; editable: boolean; canChange: boolean; onmatched?: () => void } = $props();

  type Act = 'remove' | 'revoke' | 'adopt' | 'drop';

  const FINDING: Record<S['DeviceLinkFinding'], string> = {
    exposed:
      'Its token or code crossed the network without encryption, so WrenDNS ended the link. This can be a deliberate unlink from this profile. If every new link ends like this, a proxy that ends TLS is missing from [api] trusted_proxies. Fix the connection, then make a new link.',
    other_source: "Its last call came from an address that is not this computer's.",
    late_repeat: 'The computer may not have received its token; revoke this link and make a new one.',
    two_installs: 'Two installs of the app used its token, so the token may have been copied. WrenDNS takes no report from this link until you decide. If you do not know why, revoke the link.',
    silent: 'No call for 24 hours, while the computer made DNS queries. The app may be stopped, removed or linked again.',
    unseen: 'Not seen for 90 days. Remove it if the profile is gone.',
    maker_gone: 'The administrator who made or confirmed it is disabled or gone. Check that you still want it.',
    report_conflict: 'Its app reported what belongs to another device. That can be a dock or an adapter that moved, or a false report. WrenDNS changed nothing.',
    other_mac: 'The app reports another MAC address than the one WrenDNS sees at the address that used the code, so no match is offered. Check that this is the computer you meant.',
  };
  const END: Record<string, string> = {
    revoked: 'revoked',
    unlinked: 'unlinked by the computer',
    exposed: 'ended: sent without encryption',
    unconfirmed: 'lapsed: nobody confirmed it',
    removed: 'removed',
    ended: 'reached its end date',
    device_deleted: 'ended with its device',
  };
  const STATE: Record<S['DeviceLinkState'], string> = {
    offered: 'code not used yet',
    pending: 'waits for you',
    active: 'active',
    removing: 'being removed',
    ended: 'ended',
  };
  const WHY: Record<string, string> = {
    own: "a child's profile",
    child_uses_computer: 'a child uses this computer',
    other_link_managed: 'another profile here is managed',
  };

  let data = $state<S['DeviceLinks'] | null>(null);
  let error = $state<unknown>(null);
  let busy = $state(false);
  let made = $state<S['NewDeviceLink'] | null>(null);
  let ask = $state<{ link: string; act: Act } | null>(null);
  let typed = $state<Record<string, string>>({});
  // The form. An answer has no default.
  let making = $state(false);
  let label = $state('');
  let managed = $state<boolean>();
  let shared = $state<boolean>();
  let child = $state<boolean>();
  let mayStop = $state(false);

  const first = $derived(data !== null && data.sharedUse == null);
  const ready = $derived(label.trim() !== '' && managed !== undefined && (!first || (shared !== undefined && child !== undefined)));
  const waits = $derived(data?.links.some((l) => l.state === 'offered' || l.state === 'pending') ?? false);
  const ago_ = (t: string) => ago(Date.parse(t) / 1000);
  const when = (t: string) => new Date(t).toLocaleString();
  const plain = (s = '') => s.replace(/[^a-z0-9]/gi, '');

  // The device that is open, empty once the panel is closed: a call that answers later must not read `id` then.
  let device = '';
  async function load() {
    const of = device;
    if (!of) return;
    try {
      const d = await api.deviceLinks(of);
      if (of === device) data = d;
    } catch (e) {
      if (of === device) error = e;
    }
  }
  function clear() {
    making = false;
    label = '';
    managed = shared = child = undefined;
    mayStop = false;
  }
  $effect(() => {
    device = id;
    data = made = ask = null;
    error = null;
    typed = {};
    clear();
    void load();
    return () => (device = '');
  });
  // The page stays open while a person is at the computer: a used code shows here by itself.
  $effect(() => {
    if (!waits) return;
    const t = setInterval(() => void load(), 3000);
    return () => clearInterval(t);
  });

  async function run(f: () => Promise<unknown>) {
    busy = true;
    error = null;
    try {
      await f();
      ask = null;
    } catch (e) {
      error = e;
    }
    busy = false;
    await load();
  }
  const make = () =>
    run(async () => {
      made = await api.createDeviceLink(id, {
        label: label.trim(),
        managed,
        ...(first ? { sharedUse: shared, childUse: child } : {}),
        ...(managed && mayStop ? { userMayStopDns: true } : {}),
      });
      clear();
    });
  // An address says which computer it is only while it stays with it, so the administrator marks it as fixed.
  const MAC = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;
  const isAddress = (m: string) => !MAC.test(m) && !/^(id|hostname):/i.test(m) && (!m.includes('/') || /(^[^:]+\/32|:.*\/128)$/.test(m));
  // The administrator's own change to the device: read again and written with its version.
  const change = (f: (d: S['ClientInfo']) => { match: string[]; fixed?: string[] }) =>
    run(async () => {
      const of = id;
      const { device: d, etag } = await api.client(of);
      if (!etag) throw new Error('The device cannot be changed here.');
      const input = {
        name: d.name,
        groups: d.groups,
        kind: d.kind ?? undefined,
        location: d.locationPinned ? (d.location ?? undefined) : undefined,
        ...f(d),
      };
      try {
        await api.putClient(of, input, false, undefined, etag);
      } catch (e) {
        throw e instanceof ApiError && e.status === 412 ? new Error('The device changed since this page loaded; nothing was changed. Look again and retry.') : e;
      }
      onmatched?.();
    });
  const adopt = (m: string) =>
    change((d) => ({
      match: d.match.includes(m) ? d.match : [...d.match, m],
      ...(isAddress(m) ? { fixed: [...new Set([...(d.fixed ?? []), m])] } : {}),
    }));
  const mark = (m: string, on: boolean) =>
    change((d) => ({ match: d.match, fixed: on ? [...(d.fixed ?? []), m] : (d.fixed ?? []).filter((x) => x !== m) }));
</script>

{#snippet yesno(q: string, v: boolean | undefined, set: (b: boolean) => void)}
  <div class="q">
    <span>{q}</span>
    <span class="seg" role="group" aria-label={q}>
      {#each [true, false] as b (b)}
        <button type="button" disabled={busy} aria-pressed={v === b} onclick={() => set(b)}>{b ? 'Yes' : 'No'}</button>
      {/each}
    </span>
  </div>
{/snippet}

{#snippet stop(on: boolean, set: (b: boolean) => void)}
  <label class="small"><input type="checkbox" checked={on} disabled={busy} onchange={(e) => set(e.currentTarget.checked)} /> The user may stop the DNS part</label>
  <p class="muted small">Lets the person using this profile stop the app's DNS part. Off by default. It does not remove the link, and you will still see the 24-hour silence finding.</p>
{/snippet}

<section data-testid="device-links">
  <p class="muted small">
    A link lets the Wren app on {name} show that computer's own state and its own recent blocks, and nothing else.<HelpButton id="device-links" />
  </p>
  <ErrorNote {error} />
  {#if made}
    <div class="notice ok" role="status" data-testid="device-link-string">
      <p>Link for {made.info.label}. <b>It is shown only now</b> and works once{#if made.info.codeExpiresAt}, until {when(made.info.codeExpiresAt)}{/if}.</p>
      <CopyBox cmd={made.linkString} />
      <p class="small">Send it to the computer and paste it into the Wren app there. Do not sign in to WrenDNS as administrator inside a child's profile. Keep this page open: the link shows below when the app has used it.</p>
      <p class="small muted">The app must reach WrenDNS over HTTPS. A reverse proxy that ends TLS must be in <code>[api] trusted_proxies</code>; if it is not, WrenDNS takes every token as sent in clear and ends the link at once.</p>
    </div>
  {/if}
  {#if data}
    {#each data.conflicts as c (c.linkId + c.kind)}
      <div class="notice warn small" data-testid="device-link-conflict">
        <p>An earlier primary {c.kind === 'ended' ? 'ended' : 'made'} the link “{c.label}”, and the current one never saw it.</p>
        {#if canChange}
          {@const lostEnd = c.kind === 'ended'}
          {@const settle = (apply: boolean) => run(() => api.settleDeviceLink(id, c.linkId, { kind: c.kind, version: c.version, apply }))}
          {#if lostEnd && ask?.link === c.linkId && ask.act === 'drop'}
            <p>The link then goes on working, although an administrator ended it. Is that what you want?</p>
            <button type="button" class="danger" disabled={busy} onclick={() => settle(false)}>Keep the link working</button>
            <button type="button" class="link" onclick={() => (ask = null)}>Cancel</button>
          {:else}
            <button type="button" disabled={busy} onclick={() => settle(true)}>{lostEnd ? 'End it now' : 'Bring it back'}</button>
            <button type="button" class="link" disabled={busy} onclick={() => (lostEnd ? (ask = { link: c.linkId, act: 'drop' }) : void settle(false))}>{lostEnd ? 'Keep the link…' : 'Leave it out'}</button>
          {/if}
        {/if}
      </div>
    {/each}
    {#if data.links.length === 0}<p class="empty">This device has no link.</p>{/if}
    <ul>
      {#each data.links as l (l.id)}
        {@const over = l.state === 'ended'}
        <li data-testid="device-link">
          <b>{l.label}</b>
          <span class="badge" class:warn={l.state === 'pending'}>{(over && END[l.endReason ?? '']) || STATE[l.state]}</span>
          {#if l.managed}<span class="badge info">managed: {WHY[l.managedReason ?? ''] ?? 'yes'}</span>{/if}
          <p class="muted small">
            made {ago_(l.createdAt)}
            {#if l.endedAt}· ended {ago_(l.endedAt)}{:else}
              {#if l.linkedAt}· last seen {l.lastUsedAt ? ago_(l.lastUsedAt) : 'never'}{#if l.lastSource}{' '}from <span class="mono">{l.lastSource}</span>{/if}{/if}
              {#if l.endsAt}· ends {when(l.endsAt)}{/if}
              {#if l.lapsesAt}· lapses {when(l.lapsesAt)}{/if}
              {#if l.removalEndsAt}· the removal completes by {when(l.removalEndsAt)}{/if}
            {/if}
            {#if l.fingerprint}· fingerprint <span class="mono">{l.fingerprint}</span>{/if}
          </p>
          {#each l.findings as f (f)}
            <p class="notice warn small" data-testid="device-link-finding">
              {FINDING[f]}
              {#if f === 'report_conflict'}{#each l.reportConflicts ?? [] as c (c.field + c.device)}{' '}The {c.field === 'mac' ? 'MAC address' : 'serial number'} is also that of <b>{c.name ?? c.device}</b>.{/each}{/if}
              {#if f === 'two_installs' && canChange}<button type="button" class="link small" disabled={busy} onclick={() => (ask = { link: l.id, act: 'revoke' })}>Revoke</button> <button type="button" class="link small" disabled={busy} onclick={() => run(() => api.clearDeviceLinkInstalls(id, l.id))}>I know why: clear this</button>{/if}
            </p>
          {/each}
          {#if l.claimed && !over}
            {@const c = l.claimed}
            <dl class="claims small" data-testid="device-link-claims">
              <dt>claimed by the app</dt>
              {#each [c.hostName, [c.osFamily, c.osVersion].filter(Boolean).join(' '), c.osAccount, c.appVersion] as v, i (i)}
                {#if v}<dd title={v}>{v}</dd>{/if}
              {/each}
            </dl>
          {/if}
          {#if l.reportedAt && !over}<DeviceReport {id} link={l} />{/if}
          {#if l.state === 'pending'}
            {#each l.sources ?? [] as s (s.address + s.at)}
              <p class="small" data-testid="device-link-source">Code used from <span class="mono">{s.address}</span> {ago_(s.at)}: {s.attributed ? "this computer's address" : "not known as this computer's"}</p>
            {/each}
            {#if canChange}
              <div class="notice small" data-testid="device-link-pending">
                <p>Confirm only if the app showing a fingerprint on the computer you made this link for ({name}, {l.label}) is waiting for you, and type that fingerprint here. If the app shows none, someone else used the code: revoke the link.</p>
                {#if l.sources?.some((s) => !s.attributed)}
                  <p data-testid="device-link-warning"><b>{data.perHostMatcher ? "This link was redeemed from an address that is not this computer's." : 'This link was redeemed from an address that is not matched to this device. That is expected for a new computer that is not matched yet.'}</b></p>
                {/if}
                <label>Fingerprint <input class="mono" size="10" maxlength="12" autocomplete="off" spellcheck="false" bind:value={typed[l.id]} /></label>
                <button type="button" disabled={busy || plain(typed[l.id]).length !== 8} onclick={() => run(() => api.confirmDeviceLink(id, l.id, typed[l.id]))}>Confirm the link</button>
                {#if l.offeredMatcher}
                  <button type="button" class="link" onclick={() => (ask = { link: l.id, act: 'adopt' })}>Match this computer to {name}</button>
                {/if}
              </div>
            {/if}
          {/if}
          {#if canChange && !over}
            {#if l.managed && l.state !== 'removing'}{@render stop(l.userMayStopDns, (b) => void run(() => api.patchDeviceLink(id, l.id, { userMayStopDns: b })))}{/if}
            {#if !l.managed && data.sharedUse && l.state !== 'removing'}
              <!-- REQ: API-908 (T42.6) — on a shared computer the app gets no names, unless this is on. -->
              <label class="small"><input type="checkbox" checked={l.showNames} disabled={busy} onchange={(e) => void run(() => api.patchDeviceLink(id, l.id, { showNames: e.currentTarget.checked }))} /> Show blocked names on this profile<HelpButton id="device-link-names" /></label>
              <p class="muted small">Off by default, because several people use this computer. This profile then sees every name that was blocked on it, whoever asked. When it is off, the app shows only categories, counts and whole hours.</p>
            {/if}
            {#if l.state === 'active' || l.state === 'pending'}<button type="button" class="link small" disabled={busy} aria-label={`Remove the link ${l.label}`} onclick={() => (ask = { link: l.id, act: 'remove' })}>Remove</button>{/if}
            <button type="button" class="link small" disabled={busy} aria-label={`${l.state === 'removing' ? 'Complete the removal of' : 'Revoke'} the link ${l.label}`} onclick={() => (ask = { link: l.id, act: 'revoke' })}>{l.state === 'removing' ? 'Complete now' : 'Revoke'}</button>
            {#if ask?.link === l.id && ask.act !== 'drop'}
              <div class="notice warn small" data-testid="device-link-ask">
                {#if ask.act === 'adopt' && l.offeredMatcher}
                  <p>The computer at <span class="mono">{l.offeredMatcher.matcher}</span> will get {name}'s rules. Adopt only if that is the computer you meant.</p>
                  <p>WrenDNS saw this itself. {l.offeredMatcher.reported ? 'The app reports the same MAC address.' : 'The app has not confirmed it.'}</p>
                  {#if isAddress(l.offeredMatcher.matcher)}<p>The address is marked as fixed to this computer. Give the computer that address for good, for example with a DHCP reservation.</p>{/if}
                  {#if l.offeredMatcher.randomised}<p>This MAC address is one the computer makes up and may change. Turn off random addresses for this network on the computer first.</p>{/if}
                  <button type="button" disabled={busy} onclick={() => adopt(l.offeredMatcher!.matcher)}>Adopt the match</button>
                {:else if ask.act === 'remove'}
                  <p>The app deletes what it holds and says that the administrator removed the link. If it does not answer, WrenDNS completes the removal after 14 days.</p>
                  <button type="button" disabled={busy} onclick={() => run(() => api.removeDeviceLink(id, l.id))}>Start the removal</button>
                {:else}
                  <p>For a lost or stolen computer, or a link you do not recognise. The normal way is Remove. The link ends within 30 seconds on every node that reaches the primary, and within 16 minutes on any other. This cannot be undone.</p>
                  <button type="button" class="danger" disabled={busy} onclick={() => run(() => api.revokeDeviceLink(id, l.id))}>End the link now</button>
                {/if}
                <button type="button" class="link" onclick={() => (ask = null)}>Cancel</button>
              </div>
            {/if}
          {/if}
        </li>
      {/each}
    </ul>
    {#if !first}
      <!-- REQ: API-908 (T42.5) — what the app shows, and when it can show this computer's own data. -->
      <div class="small" data-testid="device-link-self">
        {#each matches.filter(isAddress) as m (m)}
          <label><input type="checkbox" checked={fixed.includes(m)} disabled={busy || !canChange || !editable} onchange={(e) => void mark(m, e.currentTarget.checked)} /> <span class="mono">{m}</span> is fixed to this computer</label>
        {/each}
        {#if !data.perHostMatcher}
          <p class="notice warn">WrenDNS cannot tell this computer's queries from others', so the app shows no data of its own. Match the device by its MAC address, by a client ID, or by an address that is fixed to it.</p>
        {/if}
        <p class="muted">The app shows on its screen: the device's name ({name}), the name of the profile, and the group's name for linked computers, if you set one on the Groups page.</p>
        <p class="muted">If this computer asks a router that forwards to WrenDNS, its queries count as the router's: the app can then say that it saw none.</p>
        <p class="muted">A MAC address covers all of the computer's addresses, IPv6 too. A fixed address covers only itself: queries from its other addresses are not counted as this computer's.</p>
      </div>
      <div data-testid="device-link-answers">
        {#if canChange}
          {@render yesno('Does more than one person use this computer?', data.sharedUse ?? undefined, (b) => void run(() => api.patchDeviceAnswers(id, { sharedUse: b })))}
          {@render yesno('Does a child use this computer?', data.childUse ?? undefined, (b) => void run(() => api.patchDeviceAnswers(id, { childUse: b })))}
        {:else}
          <p class="small">Used by more than one person: {data.sharedUse ? 'yes' : 'no'}. Used by a child: {data.childUse ? 'yes' : 'no'}.</p>
        {/if}
      </div>
    {/if}
    {#if canChange && making}
      <form class="stack" data-testid="device-link-form" onsubmit={(e) => { e.preventDefault(); if (ready) void make(); }}>
        <label>Profile <input maxlength="64" placeholder="Sam's account" bind:value={label} /></label>
        {@render yesno("Is this a child's profile?", managed, (b) => (managed = b))}
        {#if first}
          {@render yesno('Does more than one person use this computer?', shared, (b) => (shared = b))}
          {@render yesno('Does a child use this computer?', child, (b) => (child = b))}
        {/if}
        {#if managed}<div>{@render stop(mayStop, (b) => (mayStop = b))}</div>{/if}
        <p><button type="submit" disabled={busy || !ready}>Make the link</button> <button type="button" class="link" onclick={clear}>Cancel</button></p>
      </form>
    {:else if canChange}
      <p><button type="button" disabled={busy} onclick={() => { made = null; making = true; }}>Link a profile</button></p>
    {/if}
  {/if}
</section>

<style>
  /* A grid item of the drawer: without this the one-line link string makes the panel wider than it. */
  section {
    min-width: 0;
    overflow-wrap: anywhere;
  }
  ul {
    list-style: none;
    margin: 0;
    padding: 0;
  }
  li {
    padding: var(--space-2) 0;
    border-bottom: 1px solid var(--border);
  }
  .q {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
    align-items: center;
    justify-content: space-between;
    margin: var(--space-1) 0;
  }
  .claims {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-1) var(--space-2);
    align-items: center;
    margin: var(--space-1) 0;
  }
  .claims dd {
    margin: 0;
    max-width: 16rem;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    unicode-bidi: isolate;
    padding: 0 var(--space-2);
    border: 1px dashed var(--border-strong);
    border-radius: var(--radius-sm);
  }
</style>
