<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: DSC-918 (T31.11c; ADR-1118 note (e)) - the CMDB companion's shell: a sign-in landing
  // while there is no session, then two pages, Status and Settings, picked by the hash. The pages
  // of T31.12 (the CI list, the review queue) come later. Embedded in the node's pane the brand
  // header is dropped (contract section 8: the pane carries WrenDNS's own).
  import { onMount } from 'svelte';
  import { ApiError, getJson, type Status as StatusT } from './api';
  import { announceApp, isEmbedDoc, isEmbedded, type HandoffAnswer } from './handoff';
  import SignIn from './SignIn.svelte';
  import Status from './Status.svelte';
  import Settings from './Settings.svelte';

  type Page = 'status' | 'settings';
  const pageOf = (h: string): Page => (h.replace(/^#\/?/, '') === 'settings' ? 'settings' : 'status');

  let phase = $state<'loading' | 'signin' | 'ready' | 'error'>('loading');
  let status = $state<StatusT | null>(null);
  let problem = $state('');
  let busy = $state(false);
  let page = $state<Page>(pageOf(location.hash));
  const embedded = isEmbedded();

  async function refresh() {
    busy = true;
    try {
      status = await getJson<StatusT>('/api/v1/status');
      phase = 'ready';
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) phase = 'signin';
      else {
        problem = e instanceof Error ? e.message : String(e);
        phase = 'error';
      }
    } finally {
      busy = false;
    }
  }

  function signedIn(a: HandoffAnswer) {
    // The embed entry hands over to the application document at the route the shell asked for.
    const asked = new URLSearchParams(location.search).get('route') ?? '';
    const next = pageOf(asked.replace(/^\//, '') || a.route || '');
    if (isEmbedDoc()) location.replace(`/#/${next}`);
    else refresh();
  }

  onMount(() => {
    const onHash = () => (page = pageOf(location.hash));
    window.addEventListener('hashchange', onHash);
    if (isEmbedDoc()) phase = 'signin';
    else {
      refresh();
      announceApp();
    }
    return () => window.removeEventListener('hashchange', onHash);
  });
</script>

<div class="shell" class:embedded>
  {#if !embedded}
    <header class="top">
      <span class="brand">WrenDNS CMDB</span>
      {#if phase === 'ready'}
        <nav aria-label="CMDB">
          <a href="#/status" aria-current={page === 'status' ? 'page' : undefined}>Status</a>
          <a href="#/settings" aria-current={page === 'settings' ? 'page' : undefined}>Settings</a>
        </nav>
      {/if}
    </header>
  {:else if phase === 'ready'}
    <nav class="compact" aria-label="CMDB">
      <a href="#/status" aria-current={page === 'status' ? 'page' : undefined}>Status</a>
      <a href="#/settings" aria-current={page === 'settings' ? 'page' : undefined}>Settings</a>
    </nav>
  {/if}
  <main>
    {#if phase === 'loading'}
      <p class="muted" role="status">Loading…</p>
    {:else if phase === 'signin'}
      <SignIn onsignedin={signedIn} />
    {:else if phase === 'error'}
      <p class="notice bad" role="alert" data-testid="cmdb-error">{problem}</p>
      <div class="actions"><button type="button" onclick={refresh}>Try again</button></div>
    {:else if status}
      {#if page === 'settings'}
        <Settings {status} onchange={refresh} />
      {:else}
        <Status {status} onrefresh={refresh} {busy} />
      {/if}
    {/if}
  </main>
</div>
