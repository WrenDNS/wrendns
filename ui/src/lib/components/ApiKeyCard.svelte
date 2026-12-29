<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-908 (T42.5, ADR-1224) — the keys of this node's API certificate, as linked computers know them: the one in
  // use, the next one with its date, those announced for a certificate of the administrator's own, and the warning
  // about a key that came without being announced.
  import { api, type S } from '../api';
  import CopyBox from './CopyBox.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  let key = $state<S['ApiKey'] | null>(null);
  let error = $state<unknown>(null);
  let busy = $state(false);
  let ask = $state(false);
  let text = $state('');

  const day = (t: string) => new Date(t).toLocaleDateString();
  const pins = $derived(key?.announced.map((a) => a.pin) ?? []);

  $effect(() => {
    api.apiKey().then((k) => (key = k), (e) => (error = e));
  });
  async function run(f: () => Promise<S['ApiKey']>) {
    busy = true;
    error = null;
    try {
      key = await f();
      ask = false;
      text = '';
    } catch (e) {
      error = e;
    }
    busy = false;
  }
</script>

{#if key && key.source !== 'none'}
  <section class="card" data-testid="api-key">
    <h2>Key for linked computers<HelpButton id="api-key" /></h2>
    <p class="muted small">A linked computer accepts {key.node} by this key. Each node has its own: open this page on the others for theirs.</p>
    <ErrorNote {error} />
    {#if key.unannounced}
      <div class="notice bad small" data-testid="api-key-warning">
        <p><b>The key in use was not announced.</b> Computers that were linked before {day(key.unannounced.since)} cannot reach this node. Put the earlier certificate back, announce the new key here, and install it 30 days later. If you cannot, make a new link for each computer.</p>
        <button type="button" class="link" disabled={busy} onclick={() => run(api.dismissApiKeyWarning)}>I have seen this: clear it</button>
      </div>
    {/if}
    {#if key.pin}<CopyBox cmd={key.pin} testid="api-key-pin" />{/if}
    {#if !key.told}
      <p class="small">This is your own certificate, and its key is not announced: linked computers check it by its chain, like a browser.</p>
    {/if}
    {#if key.next}
      <div data-testid="api-key-next">
        <p class="small">Next key, {key.next.servedFrom ? `in use from about ${day(key.next.servedFrom)} (days on which this node is off do not count)` : 'told to linked computers within minutes; in use 30 days after that'}:</p>
        <CopyBox cmd={key.next.pin} testid="api-key-next-pin" />
        <button type="button" class="link small" disabled={busy} onclick={() => run(api.cancelNextApiKey)}>Keep the key in use instead</button>
      </div>
    {:else if key.source === 'node'}
      {#if ask}
        <div class="notice small">
          <p>{key.node} makes a new key and tells every linked computer now. It changes to that key by itself after 30 days. A computer that does not connect in that time needs a new link.</p>
          <button type="button" disabled={busy} onclick={() => run(api.makeNextApiKey)}>Announce a new key</button>
          <button type="button" class="link" onclick={() => (ask = false)}>Cancel</button>
        </div>
      {:else}
        <p><button type="button" disabled={busy} onclick={() => (ask = true)}>Change the key…</button></p>
      {/if}
    {/if}
    {#each key.announced as a (a.pin)}
      <div data-testid="api-key-announced">
        <p class="small">{a.pin === key.pin ? 'Announced, and in use' : `Announced for your own certificate: install it from ${day(a.readyAt)}, if this node's clock was right when you announced it`}{#if a.pin !== key.pin}: <span class="mono">{a.pin}</span>{/if}</p>
        <button type="button" class="link small" disabled={busy} onclick={() => run(() => api.announceApiKeys(pins.filter((p) => p !== a.pin)))}>Take it back</button>
      </div>
    {/each}
    {#if key.announced.length < 2}
      <details class="small">
        <summary>Announce the key of your own certificate</summary>
        <label>Its pin (<code>sha256/…</code>) or the certificate as PEM <textarea rows="4" class="mono" spellcheck="false" bind:value={text}></textarea></label>
        <button type="button" disabled={busy || !text.trim()} onclick={() => run(() => api.announceApiKeys([...pins, text]))}>Announce it</button>
      </details>
    {/if}
  </section>
{/if}

<style>
  .mono {
    overflow-wrap: anywhere;
  }
  textarea {
    display: block;
    width: 100%;
  }
</style>
