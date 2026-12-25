<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: CLD-923, FLT-006, DNS-901 (T36.8a, ADR-1177) — the keys of one configured device: make a DoH key or a DoT
  // label, rotate one with a grace, revoke one. A value is on the page once, from the answer that made it, and
  // leaves with the panel: nothing stores it.
  import { api, type S } from '../api';
  import { ago } from '../format';
  import { copyText } from '../theme';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  let { id, name, canChange }: { id: string; name: string; canChange: boolean } = $props();

  type Kind = S['DeviceKeyTransport'];
  const what: Record<Kind, string> = { doh: 'DoH key', dot: 'DoT label' };
  const GRACES = [
    { s: 0, text: 'ends at once' },
    { s: 3600, text: 'works for 1 more hour' },
    { s: 86_400, text: 'works for 24 more hours' },
    { s: 604_800, text: 'works for 7 more days' },
  ];

  let keys = $state<S['DeviceKeys'] | null>(null);
  let error = $state<unknown>(null);
  let busy = $state(false);
  let made = $state<{ kind: Kind; value: string } | null>(null);
  let copied = $state('');
  let ask = $state<{ keyId: string; do: 'rotate' | 'revoke' } | null>(null);
  let grace = $state(86_400);

  async function load() {
    try {
      keys = await api.deviceKeys(id);
    } catch (e) {
      error = e;
    }
  }
  $effect(() => {
    void id;
    made = null;
    ask = null;
    error = null;
    void load();
  });

  async function run(f: () => Promise<S['DeviceKeyChange']>) {
    busy = true;
    error = null;
    made = null;
    copied = '';
    try {
      const c = await f();
      if (c.value && c.key) made = { kind: c.key.transport, value: c.value };
      ask = null;
    } catch (e) {
      error = e;
    }
    busy = false;
    await load();
  }
  async function copy(v: string) {
    copied = (await copyText(v)) ? 'Copied' : 'Could not copy: select the text';
  }
  const full = $derived((keys?.keys.length ?? 0) >= (keys?.max ?? 8));
</script>

<section data-testid="device-keys">
  <p class="muted small">
    A key lets {name} use this WrenDNS away from home, on a listener that asks for a key.<HelpButton id="device-keys" />
  </p>
  <ErrorNote {error} />
  {#if made}
    <div class="notice ok" role="status" data-testid="device-key-value">
      <p>New {what[made.kind]}. <b>It is shown only now:</b> set it on the device before you close this panel.</p>
      <code class="mono">{made.value}</code>
      <button type="button" class="link small copy-btn" onclick={() => copy(made?.value ?? '')}>Copy</button>
      <span role="status" aria-live="polite">{copied}</span>
      <p class="small muted">
        {#if made.kind === 'doh'}
          DoH address: your server's DoH address, then <code>/</code> and the key.
        {:else}
          Private DNS name: the label, then <code>.</code> and your server's name. The label is sent in clear.
        {/if}
      </p>
    </div>
  {/if}
  {#if keys}
    {#if keys.keys.length === 0}
      <p class="empty">This device has no key.</p>
    {:else}
      <ul class="keys">
        {#each keys.keys as k (k.keyId)}
          <li data-testid="device-key">
            <b>{what[k.transport]}</b> <code class="mono small">{k.keyId.slice(0, 8)}</code>
            <span class="muted small">made {ago(k.created)}{#if k.until}, ends {new Date(k.until * 1000).toLocaleString()}{/if}</span>
            {#if canChange}
              {#if !k.until}
                <button type="button" class="link small" disabled={busy} aria-label={`Rotate the ${what[k.transport]} ${k.keyId.slice(0, 8)}`} onclick={() => (ask = { keyId: k.keyId, do: 'rotate' })}>Rotate</button>
              {/if}
              <button type="button" class="link small" disabled={busy} aria-label={`Revoke the ${what[k.transport]} ${k.keyId.slice(0, 8)}`} onclick={() => (ask = { keyId: k.keyId, do: 'revoke' })}>Revoke</button>
            {/if}
            {#if ask?.keyId === k.keyId}
              <div class="notice warn small" data-testid="device-key-confirm">
                {#if ask.do === 'rotate'}
                  <label>The old value <select bind:value={grace}>{#each GRACES as g (g.s)}<option value={g.s}>{g.text}</option>{/each}</select></label>
                  <button type="button" disabled={busy} onclick={() => run(() => api.rotateDeviceKey(id, k.keyId, grace))}>Make a new value</button>
                {:else}
                  <p>The device is refused with this key from now on. This cannot be undone.</p>
                  <button type="button" class="danger" disabled={busy} onclick={() => run(() => api.revokeDeviceKey(id, k.keyId))}>Revoke the key</button>
                {/if}
                <button type="button" class="link" onclick={() => (ask = null)}>Cancel</button>
              </div>
            {/if}
          </li>
        {/each}
      </ul>
    {/if}
    {#if canChange}
      <p>
        <button type="button" disabled={busy || full} data-testid="make-doh-key" onclick={() => run(() => api.createDeviceKey(id, 'doh'))}>Make a DoH key</button>
        <button type="button" disabled={busy || full} data-testid="make-dot-label" onclick={() => run(() => api.createDeviceKey(id, 'dot'))}>Make a DoT label</button>
        {#if full}<span class="muted small">A device has at most {keys.max} keys.</span>{/if}
      </p>
    {:else}
      <p class="muted small">Only an admin can make, rotate or revoke a key.</p>
    {/if}
  {/if}
</section>

<style>
  .keys {
    list-style: none;
    padding: 0;
  }
  .keys li {
    padding: 0.4rem 0;
  }
  .notice code {
    overflow-wrap: anywhere;
  }
</style>
