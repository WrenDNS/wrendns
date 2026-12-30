<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-917, API-906 (ADR-1237, T31.34; design companion-own-names section 2) — Approve a companion: the
  // 10-minute window, the code that the companion shows, what approving it does, and the boxes. All that
  // comes from the companion is shown as text. The codes of open requests are never shown here.
  import { onDestroy, tick } from 'svelte';
  import { ApiError, api, type PasswordKept, type S } from '../api';
  import { cleanCode, minutes, READS, type LinkDraft } from '../companion-names';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  let {
    window: win,
    keep,
    guard,
    onChanged,
    onApproved,
  }: {
    window: S['NameGrantWindow'];
    keep: PasswordKept;
    /** Runs a change, and asks for a new sign-in when the last one is too old. */
    guard: (f: () => Promise<void>) => Promise<void>;
    onChanged: (w: S['NameGrantWindow'] | null) => void;
    onApproved: (g: S['NameGrantInfo'], link: LinkDraft | null) => void;
  } = $props();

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
  let onlyOpen = $state(false);
  $effect(() => {
    if (win.only) onlyOpen = false;
  });
  let code = $state('');
  let codeBad = $state(false);
  let busy = $state(false);
  let error = $state<unknown>(null);
  let pv = $state<S['NameGrantPreview'] | null>(null);
  let used = '';
  let label = $state('');
  let reads = $state<string[]>([]);
  let replace = $state(false);
  let sameApp = $state(false);
  let asLink = $state(false);
  let heading = $state<HTMLElement>();

  const run = (f: () => Promise<void>) =>
    guard(async () => {
      busy = true;
      error = null;
      try {
        await f();
      } catch (e) {
        if (e instanceof ApiError && e.code === 'reauth_required') throw e;
        error = e;
      } finally {
        busy = false;
      }
    });

  const reopen = (address: string) => run(async () => onChanged(await api.nameWindow(address ? { only: address } : {}, keep)));
  const close = () => run(async () => onChanged(await api.closeNameWindow()));
  const clear = () => run(async () => onChanged(await api.clearNameRequests()));

  async function look(e: SubmitEvent) {
    e.preventDefault();
    const c = cleanCode(code);
    codeBad = !c;
    if (!c) return;
    await run(async () => {
      const p = await api.matchNameCode({ code: c }, keep);
      used = c;
      pv = p;
      label = p.label;
      // Both are ticked at first (owner decision, 2026-12-30). A read that this page can't name isn't given.
      reads = READS.map((r) => r.id).filter((r) => p.reads?.includes(r));
      replace = sameApp = asLink = false;
      code = '';
      await tick();
      heading?.focus();
    });
  }
  const changed = $derived(!!pv && label.trim().toLowerCase() !== pv.label);
  const checkName = () =>
    run(async () => {
      pv = await api.matchNameCode({ code: used, label: label.trim().toLowerCase() }, keep);
      label = pv.label;
    });

  const blocked = $derived(!!pv?.obstacles?.length);
  const ready = $derived(!!pv && !changed && !blocked && (!pv.replaces || replace) && (!pv.companion || sameApp));
  const approve = () =>
    run(async () => {
      const p = pv;
      if (!p) return;
      const g = await api.approveNames({ code: used, label: p.label, replace, sameApp, ...(p.reads?.length ? { reads } : {}) }, keep);
      const link = asLink && !p.companion ? { id: p.id, label: p.displayName, upstream: `https://${p.names[0]}`, address: p.address } : null;
      pv = null;
      onApproved(g, link);
    });
  const refuse = () =>
    run(async () => {
      if (!pv) return;
      const w = await api.refuseNames(pv.requestId);
      pv = null;
      onChanged(w);
    });
  const toggle = (id: string, on: boolean) => (reads = on ? [...reads, id] : reads.filter((r) => r !== id));
</script>

<div class="notice" data-testid="names-window">
  <div class="row">
    <strong>Approve a companion</strong>
    <!-- Read out once when it opens, not each second. -->
    <span class="mono" role="timer" aria-live="off" data-testid="names-left">{minutes(left)} left</span>
    <button class="small" disabled={busy} onclick={close} data-testid="names-close">Close</button>
  </div>

  {#if !pv}
    <ol class="small">
      <li>Start the companion, or wait a few seconds if it runs already. It asks WrenDNS by itself.</li>
      <li>
        Read the code in the <strong>companion's own log</strong>, for example with <code>docker logs</code>. Its web page may show it too, but
        somebody in your network could change that page.
      </li>
      <li>Type the code here.</li>
    </ol>
    <form class="row-end" onsubmit={look}>
      <label class="small">
        Code from the companion
        <input
          class="mono"
          bind:value={code}
          oninput={() => (codeBad = false)}
          placeholder="K7QD-9MXA"
          autocomplete="off"
          autocapitalize="characters"
          spellcheck="false"
          maxlength="20"
          size="12"
          aria-invalid={codeBad}
          aria-describedby="names-code-note"
          data-testid="names-code"
        />
      </label>
      <button class="primary" disabled={busy || !code.trim()} data-testid="names-look">{busy ? 'Looking…' : 'Look at it'}</button>
    </form>
    <p class="small" id="names-code-note" role="status">
      {#if codeBad}
        <strong data-testid="names-code-bad">That is no code.</strong> A code has 8 letters and digits, like K7QD-9MXA.
      {:else if win.ready}
        {win.ready === 1 ? 'A companion shows' : `${win.ready} companions show`} a code now. Which one is never shown here.
      {:else}
        No companion shows a code yet.
      {/if}
    </p>
    <ErrorNote {error} />

    {#if win.full}
      <div class="notice warn small" data-testid="names-full">
        <strong>Full.</strong> {win.maxRequests} devices wait for an approval, so yours may not get in. End their requests, or take only your companion's
        address.
        <button class="small" disabled={busy} onclick={clear} data-testid="names-clear">Clear the requests</button>
      </div>
    {/if}
    {#if win.only}
      <p class="small" data-testid="names-only-set">
        Only the device <code>{win.only}</code> may ask.
        <button class="link small" disabled={busy} onclick={() => reopen('')}>Let any device ask</button>
      </p>
    {:else}
      <label class="small">
        <input type="checkbox" bind:checked={onlyOpen} data-testid="names-only" /> Only from this device
      </label>
      {#if onlyOpen}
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
      {/if}
    {/if}
  {:else}
    <h4 tabindex="-1" bind:this={heading} data-testid="names-preview"><bdi>{pv.displayName}</bdi> <span class="muted mono">({pv.id})</span></h4>
    <p class="notice warn small"><strong>WrenDNS can't check who this is.</strong> The name and the ID are what the companion says.</p>
    <dl class="facts small">
      <dt>Address</dt>
      <dd class="mono" data-testid="names-address">{pv.address}</dd>
      <dt>MAC</dt>
      <dd data-testid="names-mac">
        {#if pv.mac}<span class="mono">{pv.mac}</span>{#if !pv.macConfirmed}{' '}<span class="muted">(stated by the companion; your router doesn't confirm it)</span>{/if}
        {:else}<span class="muted">not stated</span>{/if}
      </dd>
      {#if pv.deviceName}<dt>Known as</dt><dd><bdi>{pv.deviceName}</bdi></dd>{/if}
      {#if pv.vendor}<dt>Maker</dt><dd>{pv.vendor}</dd>{/if}
      <dt>Asked at</dt>
      <dd>{pv.node}</dd>
    </dl>
    <p class="small"><strong>Compare them with the ones beside the code.</strong> If one is different, refuse the request.</p>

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
          You have a local record for <code>{pv.existingRecords.join(', ')}</code>. The companion takes it over when it sets the same content, and is refused
          otherwise.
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

    {#if pv.replaces}
      <div class="notice warn small">
        <label>
          <input type="checkbox" bind:checked={replace} data-testid="names-replace" />
          <strong>Replace the approved companion with this ID.</strong> A companion <code>{pv.id}</code> sets its names already. Its key ends with this
          approval.
        </label>
      </div>
    {/if}
    {#if pv.companion}
      <div class="notice warn small">
        <label>
          <input type="checkbox" bind:checked={sameApp} data-testid="names-same-app" />
          <strong>This is the same app as the registered companion <code>{pv.id}</code>.</strong>
          {#if pv.managedRecordEnds}WrenDNS manages that companion's DNS record now. From the approval on the companion sets it itself.{/if}
        </label>
      </div>
    {/if}

    <fieldset class="boxes small">
      <legend>With the approval</legend>
      {#each READS.filter((r) => pv?.reads?.includes(r.id)) as r (r.id)}
        <label>
          <input type="checkbox" checked={reads.includes(r.id)} onchange={(e) => toggle(r.id, e.currentTarget.checked)} data-testid={`names-read-${r.id}`} />
          <span><strong>Let it read: {r.label}.</strong> <span class="muted">{r.what}</span></span>
        </label>
      {/each}
      {#if !pv.companion}
        <label>
          <input type="checkbox" bind:checked={asLink} data-testid="names-as-link" />
          <span>
            <strong>Also add it to the menu as a link.</strong>
            <span class="muted">You see the entry and confirm it as a change of its own after the approval.</span>
          </span>
        </label>
      {/if}
      <HelpButton id="companion-names-reads" />
    </fieldset>

    <ErrorNote {error} />
    <div class="row mt2">
      <button class="primary" disabled={busy || !ready} onclick={approve} data-testid="names-approve">{busy ? 'Working…' : 'Approve'}</button>
      <button disabled={busy} onclick={refuse} data-testid="names-refuse">Refuse</button>
      <button class="link" disabled={busy} onclick={() => ((pv = null), (error = null))} data-testid="names-back">Another code</button>
    </div>
  {/if}
</div>

<style>
  .facts {
    display: grid;
    grid-template-columns: max-content minmax(0, 1fr);
    gap: var(--space-1) var(--space-3);
  }
  .facts dd {
    margin: 0;
    overflow-wrap: anywhere;
  }
  .boxes {
    display: grid;
    gap: var(--space-2);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
  }
  .boxes label {
    display: flex;
    gap: var(--space-2);
    align-items: start;
  }
  h4 {
    overflow-wrap: anywhere;
  }
  li {
    overflow-wrap: anywhere;
  }
</style>
