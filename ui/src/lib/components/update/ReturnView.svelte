<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-910 (T43.7, T43.6; design 8.1 steps 4 and 5, 8.4, D5; ADR-1125 points 25a and 27) — the
  // OIDC admin's return page: the entry node sends the browser back to the Cluster page with the
  // outcome in the address's #fragment, which the main bundle took out of the address at once
  // (`takeUpdateReturn`) and keeps in memory. Anyone can write such a link, so the page states only
  // what the cluster reports: on `done` it reads the update status and shows the rollout the cluster
  // reports (its version, state and who started it) or that none is under way, never an operation or
  // a node from the address; a status it can't read is said so, with a retry; a refusal shows only a
  // code (and reason) the glossary knows. A code wait asks for the authenticator code, which the
  // primary checks, with the handle, against the user and the browser that began the flow.
  import { ApiError, api, type S } from '../../api';
  import { activeRollout, known, refreshUpdates, say, updateReturn, updates } from '../../updates.svelte';
  import { problemText } from './text';

  let { onprogress }: { onprogress: () => void } = $props();

  // Read once at mount, then dropped from memory too.
  const back = updateReturn.value;
  updateReturn.value = null;
  const outcome = back?.outcome ?? '';
  let proof = $state(back?.proof ?? '');
  const refusal = new ApiError({ status: 403, code: (back?.code || 'reauth_failed') as S['Code'], reason: back?.reason || undefined, detail: '' });

  // What the cluster reports, read now: the fragment alone proves nothing. A read that fails says so
  // (it never reads as "no update under way").
  let checked = $state(false);
  let unread = $state(false);
  async function check() {
    checked = false;
    await refreshUpdates();
    unread = !!updates.error;
    checked = true;
  }
  void check();
  const rollout = $derived(checked && !unread ? activeRollout(updates.overview) : null);
  let totp = $state('');
  let busy = $state(false);
  let error = $state<unknown>(null);
  let sent = $state(false);

  async function send() {
    busy = true;
    error = null;
    const code = totp;
    totp = '';
    try {
      await api.updateProofCode({ proof, totp: code });
      proof = '';
      sent = true;
      onprogress();
    } catch (e) {
      error = e;
      // A code wait is used once: after a refusal the flow has to start again.
      if (e instanceof ApiError && e.code !== 'too_many_attempts') proof = '';
    } finally {
      busy = false;
    }
  }
</script>

<section class="return" data-testid="update-return" data-outcome={outcome}>
  {#if outcome === 'done'}
    {#if !checked}
      <p class="muted" role="status" data-testid="update-return-checking">Checking with the cluster…</p>
    {:else if unread}
      <p class="notice bad" role="alert" data-testid="update-return-unread">{say('return_unread')}</p>
      <button onclick={check} data-testid="update-return-retry">Try again</button>
    {:else if rollout}
      <p class="notice ok" role="status" data-testid="update-return-done">{say('return_done', { version: rollout.targetVersion, state: rollout.state, by: rollout.by })}</p>
    {:else}
      <p class="notice" role="status" data-testid="update-return-none">{say('return_none')}</p>
    {/if}
    <button class="primary" onclick={onprogress} data-testid="update-return-progress">Show the progress</button>
  {:else if outcome === 'code'}
    <p data-testid="update-return-code">{say('return_code')}</p>
    {#if proof}
      <label class="field">Authenticator code
        <input bind:value={totp} inputmode="numeric" autocomplete="one-time-code" aria-label="Authenticator code" data-testid="update-return-totp" />
      </label>
      <button class="primary" disabled={busy || !totp} onclick={send} data-testid="update-return-send">{busy ? 'Working…' : 'Send the code'}</button>
    {:else if !sent}
      <p class="muted small">{say('return_again')}</p>
    {/if}
  {:else if outcome === 'failed'}
    <p class="notice bad" role="alert" data-testid="update-return-failed">
      Nothing was done. {known(`problem:${refusal.code}`) ? problemText(refusal) : say('return_refused')}
    </p>
  {:else}
    <p class="muted">Nothing to show.</p>
  {/if}
  {#if error}<p class="notice bad small" role="alert" data-testid="update-error">{problemText(error)}</p>{/if}
</section>

<style>
  .field {
    display: grid;
    gap: var(--space-1);
    max-width: 240px;
    margin: var(--space-2) 0;
  }
</style>
