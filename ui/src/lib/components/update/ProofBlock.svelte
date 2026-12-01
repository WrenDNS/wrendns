<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-910 (T43.7; ADR-1124 point 18, design 8.1, 8.4, D5, D8) — the proof made at the click of
  // Start, Retry and Continue: a local admin types the password (and the authenticator code when the
  // account has one), sent with that one request and cleared after it; a password-only account sees the
  // warning line. An OIDC admin is sent to the identity provider to sign in again ("Sign in again to
  // update"), and comes back to the Cluster page with the outcome.
  import { api, type S, type UpdateOidcBegin } from '../../api';
  import { session } from '../../session.svelte';
  import ProofFields from '../ProofFields.svelte';
  import HelpButton from '../HelpButton.svelte';
  import { say } from '../../updates.svelte';
  import { problemText, proofRouteMissing } from './text';

  let {
    operation,
    label,
    disabled = false,
    begin,
    run,
    onfail = undefined,
  }: {
    operation: 'start' | 'retry' | 'skip';
    label: string;
    disabled?: boolean;
    /** The operation's own fields, for an OIDC admin's sign-in. */
    begin: () => Omit<UpdateOidcBegin, 'operation'>;
    /** Sends the operation with a local admin's proof. */
    run: (proof: S['UpdateProofRequest']) => Promise<void>;
    onfail?: (e: unknown) => void;
  } = $props();

  let password = $state('');
  let totp = $state('');
  let busy = $state(false);
  let error = $state<unknown>(null);

  const oidc = $derived(!!session.user?.oidcProvider);
  const hasCode = $derived(!!session.user?.totpEnabled);

  async function go() {
    busy = true;
    error = null;
    const proof: S['UpdateProofRequest'] = { password, totp: hasCode ? totp : undefined };
    // The proof is for this one request: never kept, whatever the answer.
    password = '';
    totp = '';
    try {
      await run(proof);
    } catch (e) {
      error = e;
      onfail?.(e);
    } finally {
      busy = false;
    }
  }

  async function signInAgain() {
    busy = true;
    error = null;
    try {
      const r = await api.updateProofOidc({ operation, ...begin() });
      if (!/^https?:\/\//.test(r.authorizeUrl)) throw new Error('the sign-in address is not a web address');
      location.assign(r.authorizeUrl);
    } catch (e) {
      error = e;
      onfail?.(e);
      busy = false;
    }
  }
</script>

<div class="proof" data-testid="update-proof" data-kind={oidc ? 'oidc' : 'password'}>
  {#if oidc}
    <p class="small">{say('proof_oidc', { provider: session.user?.oidcProvider ?? '' })}<HelpButton id="update-rollout" /></p>
    <button class="primary" disabled={disabled || busy} onclick={signInAgain} data-testid="update-oidc">
      {busy ? 'Going to the provider…' : 'Sign in again to update'}
    </button>
  {:else}
    <p class="small">{say(hasCode ? 'proof_password_code' : 'proof_password')}</p>
    <ProofFields bind:password bind:totp showCode={hasCode} passwordTestId="update-password" codeTestId="update-code" />
    {#if !hasCode}
      <p class="notice warn small" data-testid="update-password-only">{say('password_only')}</p>
    {/if}
    <button class="primary" disabled={disabled || busy || !password || (hasCode && !totp)} onclick={go} data-testid="update-proof-go">
      {busy ? 'Working…' : label}
    </button>
  {/if}
  {#if error}<p class="notice bad small" role="alert" data-testid="update-error">{proofRouteMissing(error) ? say('oidc_unavailable') : problemText(error)}</p>{/if}
</div>

<style>
  .proof {
    display: grid;
    gap: var(--space-2);
    margin: var(--space-3) 0;
  }
  .proof button {
    justify-self: start;
  }
</style>
