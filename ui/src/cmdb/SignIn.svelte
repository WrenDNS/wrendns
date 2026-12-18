<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: DSC-918 (T31.11c; ADR-1121) - the sign-in landing. The CMDB has no accounts of its own:
  // every sign-in comes from WrenDNS. Inside the node's pane the page starts the handoff at once
  // (handoff.ts); opened on its own it says where to open it from. A companion that is not paired
  // yet says how to pair it.
  import { onMount } from 'svelte';
  import { ApiError, WELL_KNOWN, getJson } from './api';
  import { frameSignin, isEmbedded, type HandoffAnswer } from './handoff';
  import HelpButton from './HelpButton.svelte';

  let { onsignedin }: { onsignedin: (a: HandoffAnswer) => void } = $props();

  type Phase = 'checking' | 'unpaired' | 'needs-https' | 'ready' | 'starting' | 'waiting' | 'refused';
  let phase = $state<Phase>('checking');
  let label = $state('CMDB');
  let origins = $state<string[]>([]);
  let problem = $state('');
  const embedded = isEmbedded();

  async function check() {
    try {
      const s = await getJson<{ label?: string; source?: string }>(`${WELL_KNOWN}/session`);
      label = s.label || 'CMDB';
      const fo = await getJson<{ frame_origins: string[] }>(`${WELL_KNOWN}/frame-origins`);
      origins = fo.frame_origins ?? [];
      phase = 'ready';
      if (embedded) start();
    } catch (e) {
      if (e instanceof ApiError && e.code === 'not_registered') phase = 'unpaired';
      // REQ: DSC-918 (T31.24) - on plain HTTP the sign-in endpoints answer 404 `https_required`.
      else if (e instanceof ApiError && e.code === 'https_required') phase = 'needs-https';
      else {
        problem = e instanceof Error ? e.message : String(e);
        phase = 'refused';
      }
    }
  }

  async function start() {
    phase = 'starting';
    problem = '';
    try {
      const a = await frameSignin(() => (phase = 'waiting'));
      onsignedin(a);
    } catch (e) {
      problem = e instanceof ApiError ? `${e.message}${e.code ? ` (${e.code})` : ''}` : String(e);
      phase = 'refused';
    }
  }

  onMount(check);
</script>

<section class="card signin" data-testid="cmdb-signin">
  <div class="title-row">
    <h1>Sign in to the {label}</h1>
    <HelpButton id="cmdb-companion-signin" />
  </div>
  {#if phase === 'checking'}
    <p class="muted" role="status">Checking the sign-in…</p>
  {:else if phase === 'needs-https'}
    <p class="notice warn" role="status" data-testid="cmdb-needs-https">
      This CMDB is served over plain HTTP, so nobody can sign in here: the sign-in through WrenDNS works only over HTTPS.
    </p>
    <ol class="steps">
      <li>Give the companion its certificate and key: <code>WRENDNS_CMDB_TLS_CERT</code> and <code>WRENDNS_CMDB_TLS_KEY</code>, then restart it and open its <code>https://</code> address.</li>
      <li>Or, behind your own TLS proxy, set <code>WRENDNS_CMDB_BEHIND_TLS_PROXY=1</code> and the proxy's address in <code>WRENDNS_CMDB_TRUSTED_PROXIES</code>.</li>
    </ol>
  {:else if phase === 'unpaired'}
    <p class="notice warn" role="status" data-testid="cmdb-unpaired">
      This CMDB is not paired with WrenDNS yet, so nobody can sign in.
    </p>
    <ol class="steps">
      <li>In WrenDNS, open Settings, then Companions, and register the CMDB. WrenDNS shows a pairing bundle.</li>
      <li>Save the bundle where the companion can read it, then run <code>wrendns-cmdb pair --bundle FILE</code> (in a container: <code>docker compose exec wrendns-cmdb wrendns-cmdb pair --bundle /var/lib/wrendns-cmdb/bundle.json</code>).</li>
      <li>Restart the companion and open the CMDB from WrenDNS.</li>
    </ol>
  {:else}
    {#if embedded}
      <div class="actions">
        <button type="button" class="primary" onclick={start} disabled={phase === 'starting' || phase === 'waiting'} data-testid="cmdb-signin-start">
          Sign in through WrenDNS
        </button>
      </div>
      {#if phase === 'starting'}<p class="muted" role="status">Asking WrenDNS to sign you in…</p>{/if}
      {#if phase === 'waiting'}<p class="muted" role="status">WrenDNS answered; waiting for the sign-in…</p>{/if}
    {:else}
      <p data-testid="cmdb-open-from-node">
        Open the {label} from WrenDNS (its menu entry under Companions). WrenDNS signs you in here as the same user, with the same role.
      </p>
      {#if origins.length}
        <ul class="origins">
          {#each origins as o (o)}<li><a href={o} rel="noopener">{o}</a></li>{/each}
        </ul>
      {/if}
    {/if}
    {#if phase === 'refused'}
      <p class="notice bad" role="alert" data-testid="cmdb-signin-problem">{problem}</p>
    {/if}
  {/if}
</section>
