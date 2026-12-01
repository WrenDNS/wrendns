<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-910 (T43.7; design 8.1 steps 4 and 5, 8.4, D5) — the OIDC admin's return page: the entry
  // node sends the browser back to the Cluster page with the outcome in the address's #fragment
  // (`update=done|code|failed`, with `op`, `node`, and `code` and `reason` for a refusal, or `proof`, the
  // one-use handle of a code wait). The page reads it once and takes it out of the address and the
  // history at once (the handle is never sent to a server by the browser in a fragment); a code wait
  // asks for the authenticator code, which the primary checks before it performs the operation.
  import { api, ApiError, type S } from '../../api';
  import { navigate, route } from '../../router.svelte';
  import { say } from '../../updates.svelte';
  import { problemText } from './text';

  let { onprogress }: { onprogress: () => void } = $props();

  // Read once at mount, then cleared from the address.
  const p = new URLSearchParams(route.params);
  const outcome = p.get('update') ?? '';
  const op = p.get('op') ?? 'start';
  const node = p.get('node') ?? '';
  let proof = $state(p.get('proof') ?? '');
  const refusal = new ApiError({ status: 403, code: (p.get('code') ?? 'reauth_failed') as S['Code'], reason: p.get('reason') ?? undefined, detail: '' });
  navigate('/cluster', undefined, true);

  const what = $derived(say(`return_${op === 'retry' || op === 'skip' ? op : 'start'}`, { node }));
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
    <p class="notice ok" role="status" data-testid="update-return-done">{say('return_done', { what })}</p>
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
    <p class="notice bad" role="alert" data-testid="update-return-failed">Nothing was done. {problemText(refusal)}</p>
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
