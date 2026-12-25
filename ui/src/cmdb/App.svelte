<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: DSC-918, DSC-920, DSC-921 (T31.11c, T31.12; ADR-1118 note (e)) - the CMDB companion's
  // shell: sign-in landing while unauthenticated, then CIs, CI detail, Review queue, Quarantine,
  // Sources, Status, and Settings routed by hash and synchronized with the WrenDNS shell pane.
  import { onMount } from 'svelte';
  import { ApiError, getJson, type Status as StatusT } from './api';
  import { announceApp, isEmbedDoc, isEmbedded, type HandoffAnswer } from './handoff';
  import SignIn from './SignIn.svelte';
  import Cis from './Cis.svelte';
  import CiDetail from './CiDetail.svelte';
  import Review from './Review.svelte';
  import Quarantine from './Quarantine.svelte';
  import Conflicts from './Conflicts.svelte';
  import Changes from './Changes.svelte';
  import Sources from './Sources.svelte';
  import Status from './Status.svelte';
  import Settings from './Settings.svelte';

  type Route =
    | { name: 'cis' }
    | { name: 'ci'; uid: string }
    | { name: 'review' }
    | { name: 'quarantine' }
    | { name: 'conflicts' }
    | { name: 'changes' }
    | { name: 'sources' }
    | { name: 'status' }
    | { name: 'settings' };

  function parseRoute(raw: string): Route {
    const p = raw.replace(/^#/, '').replace(/^\/+/, '').split('?')[0];
    if (p.startsWith('ci/')) {
      const uid = decodeURIComponent(p.slice(3).split('/')[0] ?? '');
      if (uid) return { name: 'ci', uid };
    }
    switch (p) {
      case 'review': return { name: 'review' };
      case 'quarantine': return { name: 'quarantine' };
      case 'conflicts': return { name: 'conflicts' };
      case 'changes': return { name: 'changes' };
      case 'sources': return { name: 'sources' };
      case 'status': return { name: 'status' };
      case 'settings': return { name: 'settings' };
      default: return { name: 'cis' };
    }
  }

  let phase = $state<'loading' | 'signin' | 'ready' | 'error'>('loading');
  let status = $state<StatusT | null>(null);
  let problem = $state('');
  let busy = $state(false);
  let route = $state<Route>(parseRoute(location.hash));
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
    const asked = new URLSearchParams(location.search).get('route') ?? '';
    const next = (asked || a.route || '/cis').replace(/^#/, '').replace(/^\/+/, '');
    if (isEmbedDoc()) location.replace(`/#/${next}`);
    else refresh();
  }

  onMount(() => {
    const onHash = () => (route = parseRoute(location.hash));
    window.addEventListener('hashchange', onHash);
    if (isEmbedDoc()) phase = 'signin';
    else {
      refresh();
      announceApp((path) => {
        const clean = path.replace(/^#/, '').replace(/^\/+/, '');
        const next = `#/${clean || 'cis'}`;
        if (location.hash !== next) location.hash = next;
      });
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
          <a href="#/cis" aria-current={route.name === 'cis' || route.name === 'ci' ? 'page' : undefined}>CIs</a>
          <a href="#/review" aria-current={route.name === 'review' ? 'page' : undefined}>
            Review{#if status && status.review_open > 0} <span class="badge warn">{status.review_open}</span>{/if}
          </a>
          <a href="#/quarantine" aria-current={route.name === 'quarantine' ? 'page' : undefined}>
            Quarantine{#if status && status.quarantine_open > 0} <span class="badge bad">{status.quarantine_open}</span>{/if}
          </a>
          <a href="#/conflicts" aria-current={route.name === 'conflicts' ? 'page' : undefined}>
            Conflicts{#if status && status.conflicts_open > 0} <span class="badge warn">{status.conflicts_open}</span>{/if}
          </a>
          <a href="#/changes" aria-current={route.name === 'changes' ? 'page' : undefined}>
            Changes{#if status && status.macd_open + status.plans_pending > 0} <span class="badge warn">{status.macd_open + status.plans_pending}</span>{/if}
          </a>
          <a href="#/sources" aria-current={route.name === 'sources' ? 'page' : undefined}>Sources</a>
          <a href="#/status" aria-current={route.name === 'status' ? 'page' : undefined}>Status</a>
          <a href="#/settings" aria-current={route.name === 'settings' ? 'page' : undefined}>Settings</a>
        </nav>
      {/if}
    </header>
  {:else if phase === 'ready'}
    <nav class="compact" aria-label="CMDB">
      <a href="#/cis" aria-current={route.name === 'cis' || route.name === 'ci' ? 'page' : undefined}>CIs</a>
      <a href="#/review" aria-current={route.name === 'review' ? 'page' : undefined}>
        Review{#if status && status.review_open > 0} <span class="badge warn">{status.review_open}</span>{/if}
      </a>
      <a href="#/quarantine" aria-current={route.name === 'quarantine' ? 'page' : undefined}>
        Quarantine{#if status && status.quarantine_open > 0} <span class="badge bad">{status.quarantine_open}</span>{/if}
      </a>
      <a href="#/conflicts" aria-current={route.name === 'conflicts' ? 'page' : undefined}>
        Conflicts{#if status && status.conflicts_open > 0} <span class="badge warn">{status.conflicts_open}</span>{/if}
      </a>
      <a href="#/changes" aria-current={route.name === 'changes' ? 'page' : undefined}>
        Changes{#if status && status.macd_open + status.plans_pending > 0} <span class="badge warn">{status.macd_open + status.plans_pending}</span>{/if}
      </a>
      <a href="#/sources" aria-current={route.name === 'sources' ? 'page' : undefined}>Sources</a>
      <a href="#/status" aria-current={route.name === 'status' ? 'page' : undefined}>Status</a>
      <a href="#/settings" aria-current={route.name === 'settings' ? 'page' : undefined}>Settings</a>
    </nav>
  {/if}
  <main>
    {#if phase === 'ready' && status && ((status.signin.paired && ((status.signin.failing?.length ?? 0) > 0 || status.signin.keys === 0 || status.signin.pairing_needed)) || Boolean(status.pull.error))}
      <p class="notice warn" role="status" data-testid="cmdb-node-unreachable">
        WrenDNS node is unreachable or failing checks; existing CMDB pages keep reading from the local store, while new sign-ins, agent token checks, and live DNS policy reads wait until a node answers.
        {#if status.signin.failing?.length} Failing: <code>{status.signin.failing.join(', ')}</code>.{/if}
        {#if status.pull.error} Pull error: {status.pull.error}{/if}
      </p>
    {/if}
    {#if phase === 'loading'}
      <p class="muted" role="status">Loading…</p>
    {:else if phase === 'signin'}
      <SignIn onsignedin={signedIn} />
    {:else if phase === 'error'}
      <p class="notice bad" role="alert" data-testid="cmdb-error">{problem}</p>
      <div class="actions"><button type="button" onclick={refresh}>Try again</button></div>
    {:else if status}
      {#if route.name === 'cis'}
        <Cis {status} />
      {:else if route.name === 'ci'}
        <CiDetail uid={route.uid} {status} onchange={refresh} />
      {:else if route.name === 'review'}
        <Review {status} onchange={refresh} />
      {:else if route.name === 'quarantine'}
        <Quarantine {status} onchange={refresh} />
      {:else if route.name === 'conflicts'}
        <Conflicts {status} onchange={refresh} />
      {:else if route.name === 'changes'}
        <Changes {status} onchange={refresh} />
      {:else if route.name === 'sources'}
        <Sources {status} onchange={refresh} />
      {:else if route.name === 'settings'}
        <Settings {status} onchange={refresh} />
      {:else}
        <Status {status} onrefresh={refresh} {busy} />
      {/if}
    {/if}
  </main>
</div>
