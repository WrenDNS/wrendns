<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: FLT-005, OBS-903 (T58.2, ADR-1148 points 1 and 3) — the ⋯ menu of a query log row: allow or
  // block the name for this device, its group or everyone (1 hour, until midnight, always), hide the
  // name or the device from the log, or open the full form. One menu for the page, placed beside the
  // button that opened it. Entries the person's role can't use are not listed.
  import type { S } from '../api';
  import { canPerm } from '../session.svelte';
  import { assistantEntry } from '../assistant-entry.svelte';
  import { SPANS, deviceFor, hideDevice, hideName, isBroadName, namePattern, quickRule, type Action, type Device, type Done, type Scope, type Span } from '../log-actions';

  let {
    row,
    opener,
    onclose,
    onmore,
    onaround,
    oncompare,
    onask,
    ondone,
    onerror,
  }: {
    row: S['QueryRow'];
    opener: HTMLElement;
    onclose: () => void;
    onmore: (r: S['QueryRow']) => void;
    /** REQ: OBS-907 (T58.4) — the read-only entries: what else was blocked around this query, and comparing devices. */
    onaround: (r: S['QueryRow']) => void;
    oncompare: (r: S['QueryRow']) => void;
    /** REQ: API-913, AGT-901 (T59.5) — start an assistant conversation seeded with this row. */
    onask?: (r: S['QueryRow']) => void;
    ondone: (d: Done, viaKeyboard: boolean, opener: HTMLElement) => void;
    onerror: (e: unknown) => void;
  } = $props();

  // Reading what is there is part of every action: a rule or an exclusion needs read as well as write.
  const rules = canPerm('rules', 'read') && canPerm('rules', 'create') && canPerm('rules', 'update');
  const exclusions = canPerm('exclusions', 'read') && canPerm('exclusions', 'update');
  let view = $state<{ action: Action; scope: Scope } | null>(null);
  // A name too broad to act on without asking (a whole top-level domain, a single label).
  let confirm = $state<{ text: string; go: () => Promise<Done> } | null>(null);
  let kb = false; // the last activation came from the keyboard
  let opened = 0; // the entry that opened the durations, to give the focus back to it
  const broad = $derived(isBroadName(row.name));
  let busy = $state(false);
  let menu = $state<HTMLElement | undefined>();
  let pos = $state({ top: 0, left: 0 });

  // How a rule would name the device (a router's host name matches every device with that name, and says so).
  let dev = $state<Device | null>(null);
  $effect(() => {
    void deviceFor(row, 'block').then((d) => (dev = d)).catch(() => {});
  });
  const scopesFor = (a: Action): { v: Scope; l: string }[] => [
    { v: 'device', l: a === 'block' && dev?.hostname ? `all devices named ${dev.hostname}` : `this device (${dev?.label ?? row.clientName ?? row.client})` },
    ...(row.group ? [{ v: 'group' as Scope, l: `its group (${row.group})` }] : []),
    { v: 'everyone', l: 'everyone' },
  ];
  const scopeText = (v: { action: Action; scope: Scope }) => scopesFor(v.action).find((s) => s.v === v.scope)?.l;

  // Beside the button, flipped up or left when it would leave the window.
  $effect(() => {
    void view;
    if (!menu) return;
    const b = opener.getBoundingClientRect();
    const h = menu.offsetHeight;
    const w = menu.offsetWidth;
    pos = {
      top: b.bottom + h + 8 > window.innerHeight ? Math.max(8, b.top - h) : b.bottom + 2,
      left: Math.max(8, Math.min(b.right - w, window.innerWidth - w - 8)),
    };
  });
  // A view change (into or out of a submenu) puts the focus on its first entry.
  $effect(() => {
    const first = confirm ? 1 : view ? 1 : opened; // past "Back", onto "1 hour"; back onto the entry that opened it
    queueMicrotask(() => focusItem(first));
  });

  const items = () => [...(menu?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? [])];
  function focusItem(i: number) {
    const l = items();
    l[(i + l.length) % l.length]?.focus();
  }
  function close(refocus = true) {
    onclose();
    if (refocus) queueMicrotask(() => opener.isConnected && opener.focus());
  }
  function key(e: KeyboardEvent) {
    const l = items();
    const i = l.indexOf(document.activeElement as HTMLElement);
    if (e.key === 'Escape') (e.preventDefault(), close());
    else if (e.key === 'ArrowDown') (e.preventDefault(), focusItem(i + 1));
    else if (e.key === 'ArrowUp') (e.preventDefault(), focusItem(i - 1));
    else if (e.key === 'Home') (e.preventDefault(), focusItem(0));
    else if (e.key === 'End') (e.preventDefault(), focusItem(-1));
    else if ((e.key === 'ArrowLeft' || e.key === 'Backspace') && (view || confirm)) (e.preventDefault(), back());
    else if (e.key === 'ArrowRight' && !view && !confirm && l[i]?.getAttribute('aria-haspopup')) (e.preventDefault(), l[i].click());
    else if (e.key === 'Tab') close();
  }

  function back() {
    view = confirm ? view : null;
    confirm = null;
  }
  function enter(action: Action, scope: Scope, e: MouseEvent) {
    opened = items().indexOf(e.currentTarget as HTMLElement);
    view = { action, scope };
  }
  /** Run an action; a broad name is confirmed first. */
  function act(f: () => Promise<Done>, warn: string | null, e: MouseEvent) {
    kb = e.detail === 0;
    if (warn && !confirm) {
      confirm = { text: warn, go: f };
      return;
    }
    void run(f);
  }
  async function run(f: () => Promise<Done>) {
    busy = true;
    let ok = false;
    try {
      ondone(await f(), kb, opener);
      ok = true;
    } catch (e) {
      onerror(e);
    } finally {
      busy = false;
      close(!(ok && kb));
    }
  }
</script>

<svelte:window onresize={() => close()} />
<div class="scrim" role="presentation" onclick={() => close()} oncontextmenu={() => close()}></div>
<div class="menu" role="menu" aria-label={view ? `${view.action === 'allow' ? 'Allow' : 'Block'} ${row.name} for ${scopeText(view!)}` : `Actions for ${row.name}`} tabindex="-1" data-testid="row-menu" bind:this={menu} onkeydown={key} style:top="{pos.top}px" style:left="{pos.left}px">
  {#if confirm}
    <button type="button" role="menuitem" tabindex="-1" onclick={back}>‹ Back</button>
    <div class="head" data-testid="row-menu-confirm">{confirm.text}</div>
    <button type="button" role="menuitem" tabindex="-1" disabled={busy} onclick={() => run(confirm!.go)}>Yes, continue</button>
  {:else if view}
    <button type="button" role="menuitem" tabindex="-1" onclick={back}>‹ Back</button>
    <div class="head" aria-hidden="true">{view.action === 'allow' ? 'Allow' : 'Block'} {row.name} for {scopeText(view!)}</div>
    {#each SPANS as s (s.v)}
      <button type="button" role="menuitem" tabindex="-1" disabled={busy} onclick={(e) => act(() => quickRule(row, view!.action, view!.scope, s.v as Span), view!.scope === 'everyone' && broad ? `${row.name} has only ${row.name.split('.').length} label(s): it may be a whole top-level domain, a public suffix or a big shared domain. This would ${view!.action} it, and everything under it, for everyone.` : null, e)}>{s.l}</button>
    {/each}
  {:else}
    {#if rules}
      {#each ['allow', 'block'] as const as a (a)}
        {#each scopesFor(a) as s (s.v)}
          <button type="button" role="menuitem" tabindex="-1" aria-haspopup="menu" onclick={(e) => enter(a, s.v, e)}>{a === 'allow' ? 'Allow' : 'Block'} for {s.l} ›</button>
        {/each}
      {/each}
    {/if}
    {#if exclusions}
      {#if rules}<hr />{/if}
      <button type="button" role="menuitem" tabindex="-1" disabled={busy} title={`Adds ${namePattern(row.name).join(' and ')} to the log exclusions`} onclick={(e) => act(() => hideName(row), broad ? `${row.name} has only ${row.name.split('.').length} label(s): it may be a whole top-level domain, a public suffix or a big shared domain. This would hide every name under it from the log and event sinks.` : null, e)}>Hide this name from the log and event sinks</button>
      <button type="button" role="menuitem" tabindex="-1" disabled={busy} onclick={(e) => act(() => hideDevice(row), null, e)}>Hide this device from the log and event sinks</button>
    {/if}
    {#if rules || exclusions}<hr />{/if}
    <button type="button" role="menuitem" tabindex="-1" data-testid="menu-around" onclick={() => { onaround(row); close(false); }}>Blocked around this…</button>
    <button type="button" role="menuitem" tabindex="-1" data-testid="menu-compare" onclick={() => { oncompare(row); close(false); }}>Compare with other devices…</button>
    {#if assistantEntry.available && onask}
      <button type="button" role="menuitem" tabindex="-1" data-testid="menu-ask-assistant" onclick={() => { onask(row); close(false); }}>Ask the assistant about this</button>
    {/if}
    {#if rules || exclusions}
      <hr />
      <button type="button" role="menuitem" tabindex="-1" onclick={() => { onmore(row); close(false); }}>More options…</button>
    {/if}
  {/if}
</div>

<style>
  .scrim {
    position: fixed;
    inset: 0;
    z-index: 59; /* above the toasts, which can sit where a menu opens */
  }
  .menu {
    position: fixed;
    z-index: 60;
    display: grid;
    min-width: 240px;
    max-width: min(340px, calc(100vw - 16px));
    padding: 4px;
    background: var(--surface);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-md);
    box-shadow: var(--shadow-float);
  }
  .menu button {
    border: 0;
    background: none;
    text-align: left;
    min-height: 32px;
    border-radius: var(--radius-sm, 4px);
  }
  .menu button:hover,
  .menu button:focus-visible {
    background: var(--surface-2);
  }
  .head {
    padding: 4px 12px;
    font-size: 12px;
    color: var(--muted);
    overflow-wrap: anywhere;
  }
  hr {
    width: 100%;
    margin: 4px 0;
    border: 0;
    border-top: 1px solid var(--border);
  }
</style>
