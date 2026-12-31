<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-917, API-906 (ADR-1237, T31.34; design companion-own-names section 2) — Approve a companion: the
  // 10-minute window, the code that the companion shows, what approving it does, and the boxes. All that
  // comes from the companion is shown as text. The codes of open requests are never shown here.
  import { onDestroy, tick } from 'svelte';
  import { api, type PasswordKept, type S } from '../api';
  import { blockedText, minutes, READS, type LinkDraft } from '../companion-names';
  import CertConsent from './CertConsent.svelte';
  import { uiData } from '../ui-data.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  let {
    window: win,
    keep,
    busy,
    error,
    act,
    onChanged,
    onApproved,
  }: {
    window: S['NameGrantWindow'];
    keep: PasswordKept;
    busy: boolean;
    error: unknown;
    /** Runs a change: keeps its error, and asks for a new sign-in when the last one is too old. */
    act: (f: () => Promise<unknown>) => Promise<void>;
    onChanged: (w: S['NameGrantWindow']) => void;
    onApproved: (g: S['NameGrantInfo'], link: LinkDraft | null, checkByName: boolean) => void;
  } = $props();

  const words = $derived(uiData.companionNames);

  // The seconds that the server said were left, counted on by this browser's own running time.
  let heardAt = performance.now();
  let now = $state(performance.now());
  $effect(() => {
    void win;
    heardAt = now = performance.now();
  });
  const timer = setInterval(() => (now = performance.now()), 500);
  onDestroy(() => clearInterval(timer));
  const left = $derived(Math.max(0, Math.ceil(win.secondsLeft - (now - heardAt) / 1000)));

  let only = $state('');
  let code = $state('');
  let pv = $state<S['NameGrantPreview'] | null>(null);
  let used = '';
  let label = $state('');
  let reads = $state<string[]>([]);
  let replace = $state(false);
  let sameApp = $state(false);
  let asLink = $state(false);
  let findable = $state(true);
  let elsewhere = $state(false);
  // REQ: API-918 - the certificate box, ticked at first (owner decision), and the consent when the cluster has none.
  let certificate = $state(true);
  let provider = $state('');
  let agreed = $state(false);
  let heading = $state<HTMLElement>();

  /** A change of the window, whose answer is the window. */
  const change = (f: () => Promise<S['NameGrantWindow']>) =>
    act(async () => {
      onChanged(await f());
      pv = null;
    });
  const reopen = (address: string) => change(() => api.nameWindow(address ? { only: address } : {}, keep));

  async function look(e: SubmitEvent) {
    e.preventDefault();
    // The server reads it kindly (small letters, spaces, no hyphen), and doesn't count what is no code.
    const c = code;
    await act(async () => {
      const p = await api.matchNameCode({ code: c }, keep);
      used = c;
      pv = p;
      label = p.label;
      // Both are ticked at first (owner decision, 2026-12-30). A read that this page can't name isn't given.
      reads = READS.map((r) => r.id).filter((r) => p.reads?.includes(r));
      replace = sameApp = asLink = elsewhere = agreed = false;
      certificate = true;
      provider = '';
      findable = true; // ticked at first (owner decision, 2026-12-30)
      code = '';
      await tick();
      heading?.focus();
    });
  }
  const changed = $derived(!!pv && label.trim().toLowerCase() !== pv.label);
  const checkName = () =>
    act(async () => {
      pv = await api.matchNameCode({ code: used, label: label.trim().toLowerCase() }, keep);
      label = pv.label;
      elsewhere = false;
    });

  const blocked = $derived(!!pv?.obstacles?.length);
  const offer = $derived(pv?.certificate ?? null);
  const gives = $derived(!!offer && !offer.blocked && certificate);
  const consent = $derived(gives && !offer?.setUp);
  const incomplete = $derived(consent && !(provider && agreed));
  const approve = () =>
    act(async () => {
      const p = pv;
      if (!p) return;
      const cert = gives;
      // REQ: API-918 - the consent is saved first: without the entry nothing is ordered.
      if (consent) await api.putCertificate('_companions', { provider, agree_terms: agreed, enabled: true, staging: false });
      const g = await api.approveNames(
        {
          code: used,
          label: p.label,
          replace,
          sameApp,
          findable: findable && !p.noServices,
          ...(p.reads?.length ? { reads } : {}),
          ...(p.callsFrom ? { separateAddress: elsewhere } : {}),
          // Only this gives the right: a call without the field gives none.
          ...(cert ? { certificate: { allowed: true } } : {}),
        },
        keep,
      );
      // The entry has the companion's port when it said where it serves HTTPS.
      const port = p.certificate?.port;
      const link =
        asLink && !p.companion
          ? { id: p.id, label: p.displayName, upstream: `https://${p.names[0]}${port && port !== 443 ? `:${port}` : ''}`, address: p.address, ...(cert ? { port } : {}) }
          : null;
      pv = null;
      onApproved(g, link, cert && p.companion && sameApp);
    });

  const facts = $derived<[string, string, boolean, string?][]>(
    pv
      ? [
          // REQ: API-917 (ADR-1243) — a companion with a second address states no MAC.
          ...(pv.callsFrom
            ? ([
                ['Reached at', pv.address, true],
                ['Known there as', pv.deviceName ?? 'nothing', false],
                ['Calls from', pv.callsFrom, true],
                ['Known as', pv.callsFromDeviceName ?? 'nothing', false],
              ] as [string, string, boolean, string?][])
            : ([
                ['Address', pv.address, true],
                ['MAC', pv.mac ?? 'not stated', true, pv.mac && !pv.macConfirmed ? "(stated by the companion; your router doesn't confirm it)" : ''],
                ['Known as', pv.deviceName ?? 'nothing', false],
              ] as [string, string, boolean, string?][])),
          ['Maker', pv.vendor ?? 'unknown', false],
          ['Asked at', pv.node, false],
        ]
      : [],
  );
  type Box = { id: string; title: string; text?: string; need?: boolean; on: boolean; set: (on: boolean) => unknown };
  // What goes with the approval, a box each. One with `need` has to be ticked: it says what else ends.
  const boxes = $derived<Box[]>([
    ...(pv?.callsFrom
      ? [{ id: 'separate-address', title: 'Yes, this app is reached at another address.', text: words.separate, need: true, on: elsewhere, set: (on: boolean) => (elsewhere = on) }]
      : []),
    ...(pv?.replaces
      ? [{ id: 'replace', title: `Replace the approved companion ${pv.id}.`, text: words.replace, need: true, on: replace, set: (on: boolean) => (replace = on) }]
      : []),
    ...(pv?.companion
      ? [
          {
            id: 'same-app',
            title: `This is the same app as the registered companion ${pv.id}.`,
            text: pv.managedRecordEnds ? words.managed : '',
            need: true,
            on: sameApp,
            set: (on: boolean) => (sameApp = on),
          },
        ]
      : []),
    ...READS.filter((r) => pv?.reads?.includes(r.id)).map((r) => ({
      id: `read-${r.id}`,
      title: `Let it read ${r.label}.`,
      text: words.reads?.[r.id],
      on: reads.includes(r.id),
      set: (on: boolean) => (reads = on ? [...reads, r.id] : reads.filter((x) => x !== r.id)),
    })),
    // REQ: API-919 — without a service name there is nothing to find.
    ...(pv && !pv.noServices
      ? [{ id: 'findable', title: 'Can be found on the network.', text: words.findable, on: findable, set: (on: boolean) => (findable = on) }]
      : []),
    ...(pv?.companion ? [] : [{ id: 'as-link', title: 'Also add it to the menu as a link.', text: words.link, on: asLink, set: (on: boolean) => (asLink = on) }]),
  ]);
  const ready = $derived(!changed && !blocked && !incomplete && boxes.every((b) => b.on || !b.need));
</script>

<div class="notice" data-testid="names-window">
  <div class="row">
    <strong>Approve a companion</strong>
    <!-- Read out once when it opens, not each second. -->
    <span class="mono" role="timer" aria-live="off" data-testid="names-left">{minutes(left)} left</span>
    <button class="small" disabled={busy} onclick={() => change(api.closeNameWindow)} data-testid="names-close">Close</button>
  </div>

  {#if !pv}
    <ol class="small">
      {#each words.steps ?? ["Read the code in the companion's own log.", 'Type the code here.'] as s (s)}<li>{s}</li>{/each}
    </ol>
    <form class="row-end" onsubmit={look}>
      <label class="small">
        Code from the companion
        <input
          class="mono"
          bind:value={code}
          placeholder="K7QD-9MXA"
          autocomplete="off"
          autocapitalize="characters"
          spellcheck="false"
          maxlength="20"
          size="12"
          aria-describedby="names-code-note"
          data-testid="names-code"
        />
      </label>
      <button class="primary" disabled={busy || !code.trim()} data-testid="names-look">{busy ? 'Looking…' : 'Look at it'}</button>
    </form>
    <p class="small" id="names-code-note" role="status">
      {win.ready ? `Companions that show a code now: ${win.ready}. Which ones is never shown here.` : 'No companion shows a code yet.'}
    </p>
    <ErrorNote {error} />

    {#if win.full}
      <div class="notice warn small" data-testid="names-full">
        <strong>Full.</strong> {words.full}
        <button class="small" disabled={busy} onclick={() => change(api.clearNameRequests)} data-testid="names-clear">Clear the requests</button>
      </div>
    {/if}
    {#if win.only}
      <p class="small" data-testid="names-only-set">
        Only the device <code>{win.only}</code> may ask.
        <button class="link small" disabled={busy} onclick={() => reopen('')}>Let any device ask</button>
      </p>
    {:else}
      <details class="small">
        <summary data-testid="names-only">Only from this device</summary>
        <form
          class="row-end"
          onsubmit={(e) => {
            e.preventDefault();
            void reopen(only.trim());
          }}
        >
          <label class="small">Address of the companion <input class="mono" bind:value={only} placeholder="192.0.2.80" data-testid="names-only-address" /></label>
          <button class="small" disabled={busy || !only.trim()} data-testid="names-only-go">Take only this device</button>
        </form>
      </details>
    {/if}
  {:else}
    <h4 tabindex="-1" bind:this={heading} data-testid="names-preview"><bdi>{pv.displayName}</bdi> <span class="muted mono">({pv.id})</span></h4>
    <p class="notice warn small"><strong>WrenDNS can't check who this is.</strong> The name and the ID are what the companion says.</p>
    <dl class="sys small" data-testid="names-facts">
      {#each facts as [k, v, mono, note] (k)}
        <dt>{k}</dt>
        <dd><bdi class:mono>{v}</bdi> <span class="muted">{note}</span></dd>
      {/each}
    </dl>
    {#if pv.callsFrom}
      <p class="small" data-testid="names-two-addresses">
        It calls from <code>{pv.callsFrom}</code>{#if pv.callsFromDeviceName}{' '}(<bdi>{pv.callsFromDeviceName}</bdi>){/if} and asks to be reached at
        <code>{pv.address}</code>{#if pv.deviceName}{' '}(<bdi>{pv.deviceName}</bdi>){/if}.
        <HelpButton id="companion-names-separate" />
      </p>
      <p class="small">
        <strong>Compare the address that it is reached at with the one beside the code.</strong> The one that it calls from isn't part of the code: check here that it is that computer. If one is wrong,
        refuse the request.
      </p>
    {:else}
      <p class="small"><strong>Compare them with the ones beside the code.</strong> If one is different, refuse the request.</p>
    {/if}

    <form
      class="row-end"
      onsubmit={(e) => {
        e.preventDefault();
        if (changed) void checkName();
      }}
    >
      <label class="small">Name in your network <input class="mono" bind:value={label} autocomplete="off" spellcheck="false" data-testid="names-label" /></label>
      <button class="small" disabled={busy || !changed || !label.trim()} data-testid="names-check">Check the name</button>
    </form>
    <div class="small">
      It sets exactly these DNS names:
      <ul data-testid="names-exact">
        {#each pv.names as n (n)}<li class="mono">{n}</li>{/each}
      </ul>
      {#if pv.noServices}<p class="muted">It gets no service names: {pv.noServices}.</p>{/if}
      {#if pv.existingRecords?.length}
        <p>
          <code>{pv.existingRecords.join(', ')}</code>: {words.records}
        </p>
      {/if}
    </div>
    {#if changed}<p class="small" role="status">Check the new name before you approve it.</p>{/if}
    {#if blocked}
      <div class="notice bad small" role="alert" data-testid="names-obstacles">
        <strong>This stands in the way:</strong>
        <ul>
          {#each pv.obstacles ?? [] as o (`${o.kind}${o.subject}${o.text}`)}
            <li>{#if o.subject}<code>{o.subject}</code> {/if}{o.text}</li>
          {/each}
        </ul>
        {#if pv.obstacles?.some((o) => o.kind === 'label' || o.kind === 'name_taken')}Choose another name above, and check it.{/if}
      </div>
    {/if}

    <fieldset class="boxes small">
      <legend>With the approval</legend>
      {#each boxes as b (b.id)}
        <label>
          <input type="checkbox" checked={b.on} onchange={(e) => b.set(e.currentTarget.checked)} data-testid={`names-${b.id}`} />
          <span>{#if b.need}<span class="badge warn">Confirm</span> {/if}<strong>{b.title}</strong> <span class="muted">{b.text}</span></span>
        </label>
      {/each}
      <HelpButton id="companion-names-reads" />
    </fieldset>

    {#if offer}
      <div class="boxes small" data-testid="names-certificate-box">
        <label>
          <input type="checkbox" checked={gives} disabled={!!offer.blocked} onchange={(e) => (certificate = e.currentTarget.checked)} data-testid="names-certificate" />
          <span>
            <strong>Give it a certificate that browsers trust.</strong>
            <span class="muted">{words.cert?.box}{#if offer.name} For <code>{offer.name}</code>.{/if} This name will be public for ever, in the certificate logs.</span>
          </span>
        </label>
        <HelpButton id="companion-certificates" />
        {#if offer.blocked}
          <p class="notice warn small" data-testid="names-certificate-blocked">
            {blockedText(offer, words.cert)}
            {#if offer.blocked === 'no_provider'}<a href="#/settings?tab=dns-providers">Add one under Settings, DNS providers</a>.{/if}
          </p>
        {:else if consent}
          <CertConsent providers={offer.providers ?? []} bind:provider bind:agreed />
          {#if incomplete}<p role="status" data-testid="names-certificate-next">Choose the provider and agree to the terms, or untick the box.</p>{/if}
        {/if}
      </div>
    {/if}

    <ErrorNote {error} />
    <div class="row mt2">
      <button class="primary" disabled={busy || !ready} onclick={approve} data-testid="names-approve">{busy ? 'Working…' : 'Approve'}</button>
      <button disabled={busy} onclick={() => pv && change(() => api.refuseNames(pv!.requestId))} data-testid="names-refuse">Refuse</button>
      <button class="link" disabled={busy} onclick={() => (pv = null)} data-testid="names-back">Another code</button>
    </div>
  {/if}
</div>
