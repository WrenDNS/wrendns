<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: CLD-923, FLT-006, DNS-901 (T36.8a, ADR-1177) — the keys of one configured device: make a DoH key or a DoT
  // label, rotate one with a grace, revoke one. A value is on the page once, from the answer that made it, and
  // leaves with the panel: nothing stores it.
  import { api, type S } from '../api';
  import { ago } from '../format';
  import CopyBox from './CopyBox.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  let { id, name, canChange }: { id: string; name: string; canChange: boolean } = $props();

  type Kind = S['DeviceKeyTransport'];
  const what: Record<Kind, string> = { doh: 'DoH key', dot: 'DoT label' };

  const acts = ['Rotate', 'Revoke'] as const;

  let keys = $state<S['DeviceKeys'] | null>(null);
  let error = $state<unknown>(null);
  let busy = $state(false);
  let made = $state<{ kind: Kind; value: string } | null>(null);
  let ask = $state<{ keyId: string; act: (typeof acts)[number] } | null>(null);
  let grace = $state(86_400);

  const load = () => api.deviceKeys(id).then((k) => (keys = k), (e) => (error = e));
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
</script>

<section data-testid="device-keys">
  <p class="muted small">
    A key lets {name} use this WrenDNS away from home, on a listener that asks for a key.<HelpButton id="device-keys" />
  </p>
  <ErrorNote {error} />
  {#if made}
    <div class="notice ok" role="status" data-testid="device-key-value">
      <p>New {what[made.kind]}. <b>It is shown only now:</b> set it on the device before you close this panel.</p>
      <CopyBox cmd={made.value} />
      <p class="small muted">{made.kind === 'doh' ? 'Put it after your DoH address and a “/”.' : 'Put it and a “.” before your server name.'}</p>
    </div>
  {/if}
  {#if keys}
    {#if keys.keys.length === 0}
      <p class="empty">This device has no key.</p>
    {:else}
      <ul>
        {#each keys.keys as k (k.keyId)}
          {@const label = `${what[k.transport]} ${k.keyId.slice(0, 8)}`}
          <li data-testid="device-key">
            <b>{label}</b>
            <span class="muted small">made {ago(k.created)}{#if k.until}, ends {new Date(k.until * 1000).toLocaleString()}{/if}</span>
            {#if canChange}
              {#each acts.slice(k.until ? 1 : 0) as act (act)}
                <button type="button" class="link small" disabled={busy} aria-label={`${act} the ${label}`} onclick={() => (ask = { keyId: k.keyId, act })}>{act}</button>
              {/each}
            {/if}
            {#if k.revokedInCloud}
              <p class="notice warn small" data-testid="device-key-cloud">WrenDNS Cloud has this key as revoked. It was probably revoked after the backup that this node was restored from. This node still accepts it: <b>revoke it here too.</b></p>
            {/if}
            {#if ask?.keyId === k.keyId}
              <div class="notice warn small" data-testid="device-key-confirm">
                {#if ask.act === 'Rotate'}
                  <label>The old value <select bind:value={grace}><option value={0}>ends at once</option><option value={3600}>works for 1 more hour</option><option value={86400}>works for 24 more hours</option></select></label>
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
        {#each ['doh', 'dot'] as const as t (t)}
          <button type="button" disabled={busy} onclick={() => run(() => api.createDeviceKey(id, t))}>Make a {what[t]}</button>
        {/each}
      </p>
    {/if}
  {/if}
</section>
