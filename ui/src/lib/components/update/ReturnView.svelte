<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-910 (T43.7; design 8.1 steps 4 and 5, 8.4, D5; ADR-1125 point 25a) — the OIDC admin's
  // return page: the entry node sends the browser back to the Cluster page with the outcome in the
  // address's #fragment, which the main bundle took out of the address at once (`takeUpdateReturn`)
  // and keeps in memory. Anyone can write such a link, so the page states nothing on the fragment's
  // word alone: on `done` it reads the update status and shows the rollout the cluster reports (or
  // that none is under way); a node's name shows only when the status lists that member; a refusal
  // shows only a code the glossary knows. A code wait asks for the authenticator code, which the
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

  // What the cluster reports, read now: the fragment alone proves nothing.
  let checked = $state(false);
  void refreshUpdates().finally(() => (checked = true));
  const rollout = $derived(checked ? activeRollout(updates.overview) : null);
  // A node's name from the address shows only when the status lists that member.
  const node = $derived(back?.node && updates.overview?.nodes.some((n) => n.node === back.node) ? back.node : '');
  const what = $derived(say(`return_${back && back.op !== 'start' && node ? back.op : 'start'}`, { node }));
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
    {:else if rollout}
      <p class="notice ok" role="status" data-testid="update-return-done">{say('return_done', { what, version: rollout.targetVersion, state: rollout.state })}</p>
    {:else}
      <p class="notice" role="status" data-testid="update-return-none">{say('return_none', { what })}</p>
    {/if}
    <button class="primary" onclick={onprogress} data-testid="update-return-progress">Show the progress</button>
  {:else if outcome === 'code'}
    <p data-testid="update-return-code">{say('return_code', { what })}</p>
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
