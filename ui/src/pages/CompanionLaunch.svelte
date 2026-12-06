<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-906 (T31.22, §7.14.11, P5, BT-A10) — New-tab companion launch confirmation page
  // (`#/c-launch/<id>?nonce=...[&step_up=1][&second_factor=1]`): removes the nonce from the address
  // bar immediately via `replaceState`, keeps it in memory across local sign-in, mints the handoff
  // ticket on user click/confirmation, switches document referrer policy to `strict-origin` so the
  // browser sends a real `Origin` header, and POSTs the ticket in a form body to the companion's
  // `/.well-known/wrendns-companion/v1/callback` (never in any URL). Zero `<style>`.
  import { api, ApiError } from '../lib/api';
  import {
    buildLaunchUrl,
    companionsState,
    parseCompanionLaunchHash,
    refreshCompanions,
  } from '../lib/companions.svelte';
  import { session } from '../lib/session.svelte';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import AuthShell from './AuthShell.svelte';
  import Login from './Login.svelte';

  const initial = parseCompanionLaunchHash(location.hash);
  const compId = initial?.id ?? '';
  let nonce = $state(initial?.nonce ?? '');
  const stepUp = initial?.stepUp ?? false;
  const secondFactor = initial?.secondFactor ?? false;

  // §7.14.11 step 3: remove the nonce from the address bar at once.
  if (initial && initial.nonce) {
    history.replaceState(null, '', `#/c-launch/${encodeURIComponent(initial.id)}`);
  }

  let busy = $state(false);
  let error = $state<unknown>(null);
  let password = $state('');
  let otp = $state('');

  $effect(() => {
    if (session.user && !companionsState.loaded) {
      void refreshCompanions();
    }
  });

  const companion = $derived(companionsState.items.find((c) => c.id === compId) ?? null);

  function setStrictOriginReferrer() {
    let meta = document.querySelector<HTMLMetaElement>('meta[name="referrer"]');
    if (!meta) {
      meta = document.createElement('meta');
      meta.name = 'referrer';
      document.head.appendChild(meta);
    }
    meta.content = 'strict-origin';
  }

  function postTicketToCallback(origin: string, ticket: string) {
    // §7.14.11 step 4 (BT-A10): ensure `Origin` is non-null on the cross-site form POST.
    setStrictOriginReferrer();
    const form = document.createElement('form');
    form.method = 'POST';
    form.action = `${origin}/.well-known/wrendns-companion/v1/callback`;
    const input = document.createElement('input');
    input.type = 'hidden';
    input.name = 'ticket';
    input.value = ticket;
    form.appendChild(input);
    document.body.appendChild(form);
    form.submit();
  }

  async function continueSignin() {
    if (!companion || !nonce) return;
    busy = true;
    error = null;
    try {
      const ans = await api.issueCompanionTicket(companion.id, { nonce, purpose: 'signin' });
      nonce = '';
      postTicketToCallback(companion.origin, ans.ticket);
    } catch (e) {
      error = e;
      busy = false;
    }
  }

  async function submitStepUp(e: SubmitEvent) {
    e.preventDefault();
    if (!companion || !nonce) return;
    busy = true;
    error = null;
    try {
      // §7.14.6 P2 & §7.14.11: tab step-up never carries a URL-supplied reason or action.
      const ans = await api.issueCompanionTicket(companion.id, {
        nonce,
        purpose: 'step_up',
        require_second_factor: secondFactor || undefined,
        reauth: {
          password,
          otp: otp.trim() ? otp.trim() : undefined,
        },
      });
      nonce = '';
      postTicketToCallback(companion.origin, ans.ticket);
    } catch (e) {
      error = e;
      busy = false;
      if (!(e instanceof ApiError && e.code === 'step_up_failed')) {
        nonce = '';
      }
    }
  }

  function startAgain() {
    if (!companion) return;
    location.href = buildLaunchUrl(companion.origin, location.origin, {
      path: '/',
      query: '',
      fragment: '',
    });
  }
</script>

{#if !session.user}
  <Login />
{:else}
  <AuthShell title={companion ? `Open ${companion.label}` : 'Open companion'}>
    {#if !companionsState.loaded}
      <p class="muted">Loading companion details…</p>
    {:else if !companion}
      <div class="notice bad" data-testid="c-launch-missing">
        Companion <code>{compId || 'unknown'}</code> is not registered or is not available to your account.
      </div>
      <a class="btn mt2" href="#/">Back to WrenDNS</a>
    {:else if !nonce}
      <div class="notice warn" data-testid="c-launch-expired">
        The sign-in request was cleared (for example after an external sign-in redirect).
      </div>
      <div class="row mt2">
        <button class="primary" onclick={startAgain} data-testid="c-launch-again">
          Open {companion.label} again
        </button>
        <a class="btn" href="#/">Back to WrenDNS</a>
      </div>
    {:else if stepUp}
      <!-- §7.14.6 P2: fixed wording only, never a reason from the URL. -->
      <p data-testid="c-launch-step-up-prompt">
        <strong>{companion.label}</strong> asks you to confirm it is you.
      </p>
      {#if secondFactor}
        <p class="muted small">This action requires your second factor.</p>
      {/if}
      <form class="stack mt2" onsubmit={submitStepUp}>
        <label class="field">
          Password
          <input
            type="password"
            autocomplete="current-password"
            required
            bind:value={password}
            data-testid="c-launch-password"
          />
        </label>
        <label class="field">
          Authenticator code {secondFactor ? '(required)' : '(if enabled)'}
          <input
            inputmode="numeric"
            autocomplete="one-time-code"
            maxlength="6"
            required={secondFactor}
            bind:value={otp}
            data-testid="c-launch-otp"
          />
        </label>
        <ErrorNote {error} />
        <button class="primary" type="submit" disabled={busy} data-testid="c-launch-submit">
          {busy ? 'Checking…' : `Confirm and return to ${companion.label}`}
        </button>
      </form>
    {:else}
      <p data-testid="c-launch-prompt">
        Open <strong>{companion.label}</strong> (<code class="mono small">{companion.origin}</code>) as
        <strong>{session.user.username}</strong>.
      </p>
      <ErrorNote {error} />
      <div class="row mt2">
        <button class="primary" onclick={continueSignin} disabled={busy} data-testid="c-launch-go">
          {busy ? 'Opening…' : `Open ${companion.label}`}
        </button>
        <a class="btn" href="#/">Cancel</a>
      </div>
    {/if}
  </AuthShell>
{/if}
