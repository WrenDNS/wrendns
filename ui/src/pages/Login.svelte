<script lang="ts">
  // REQ: API-003, API-004 (T36.6) — password sign-in, OIDC buttons, and relayed hosted factor verification.
  import { api, ApiError, setCsrf } from '../lib/api';
  import { session, signedIn, refreshSession } from '../lib/session.svelte';
  import { route, navigate } from '../lib/router.svelte';
  import { verifyHostedPasskey, hasWebAuthn } from '../lib/webauthn';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import HelpButton from '../lib/components/HelpButton.svelte';
  import AuthShell from './AuthShell.svelte';

  let username = $state('');
  let password = $state('');
  let totp = $state('');
  let recovery = $state('');
  let needCode = $state(false);
  let useRecovery = $state(false);
  let busy = $state(false);
  let error = $state<unknown>(null);

  // REQ: API-004 — OIDC returns here; failures use ?loginError=(&code=), relayed factor uses ?hostedFactor=&rpId=&totp=.
  const loginError = $derived(route.params.get('loginError'));
  const loginCode = $derived(route.params.get('code'));
  const hostedFactor = $derived(route.params.get('hostedFactor'));
  const hostedRpId = $derived(route.params.get('rpId') ?? '');
  const hostedTotpOk = $derived(route.params.get('totp') !== 'false');

  const HINTS: Record<string, string> = {
    node_factor_required: 'Enroll TOTP or a passkey on your LAN under Settings → WrenDNS Cloud first.',
    pending_approval: 'Ask a LAN admin to approve this account under Settings → WrenDNS Cloud.',
    ct_alert_active: 'A LAN admin must acknowledge the CT alert before remote sign-in resumes.',
  };

  const back = $derived(
    location.hash && !location.hash.includes('loginError') && !location.hash.includes('hostedFactor') ? `/${location.hash}` : '/#/',
  );
  const startUrl = (id: string) => `/api/v1/auth/oidc/${encodeURIComponent(id)}/start?returnTo=${encodeURIComponent(back)}`;

  async function verifyHosted(mode: 'totp' | 'passkey', e?: SubmitEvent) {
    e?.preventDefault();
    if (!hostedFactor) return;
    busy = true;
    error = null;
    try {
      const body = mode === 'totp' ? { totp: totp.trim() } : { passkey: await verifyHostedPasskey(hostedFactor, hostedRpId || undefined) };
      const r = await api.hostedVerify({ challenge: hostedFactor, ...body });
      setCsrf(r.csrfToken);
      await refreshSession();
      navigate((r.returnTo?.startsWith('/#') ? r.returnTo.slice(2) : '/') || '/', undefined, true);
    } catch (err) {
      error = err;
    } finally {
      busy = false;
    }
  }

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = null;
    try {
      const r = await api.login({
        username,
        password,
        totp: needCode && !useRecovery ? totp : undefined,
        recoveryCode: needCode && useRecovery ? recovery : undefined,
      });
      signedIn(r);
    } catch (err) {
      if (err instanceof ApiError && err.code === 'totp_required') {
        needCode = true;
      } else {
        error = err;
      }
    } finally {
      busy = false;
    }
  }
</script>

<AuthShell title={hostedFactor ? 'Verify second factor' : 'Sign in'}>
  {#if loginError}
    <div class="notice bad provider-error" role="alert" data-testid="login-error">
      {loginError}{#if loginCode && HINTS[loginCode]}<div class="muted small mt2" data-testid="login-error-hint">{HINTS[loginCode]}</div>{/if}
    </div>
  {/if}
  {#if hostedFactor}
    <div class="field-stack" data-testid="hosted-factor-form">
      <p class="muted small">Verify your node-held factor{hostedRpId ? ` for ${hostedRpId}` : ''}.</p>
      {#if hostedTotpOk}
        <form class="stack" onsubmit={(e) => void verifyHosted('totp', e)}>
          <!-- REQ: API-004 (issue #64) — pattern uses a Svelte expression so `{6}` is preserved. -->
          <label class="field">Code
            <input name="hostedTotp" inputmode="numeric" autocomplete="one-time-code" pattern={"[0-9]{6}"} maxlength="6" required placeholder="123456" bind:value={totp} data-testid="hosted-verify-totp" />
          </label>
          <button class="primary" type="submit" disabled={busy} data-testid="hosted-verify-submit">{busy ? 'Verifying…' : 'Verify code'}</button>
        </form>
      {/if}
      <button type="button" disabled={busy || !hasWebAuthn} onclick={() => void verifyHosted('passkey')} data-testid="hosted-verify-passkey">
        {hasWebAuthn ? 'Verify with passkey' : 'Passkeys unavailable'}
      </button>
      <ErrorNote {error} />
      <button type="button" class="link" onclick={() => { error = null; totp = ''; navigate('/', undefined, true); }} data-testid="hosted-verify-cancel">Back to sign in</button>
    </div>
  {:else}
    {#if session.oidc.length}
      <div class="providers">
        {#each session.oidc as p (p.id)}
          <a class="btn provider" href={startUrl(p.id)}>Sign in with {p.name}</a>
        {/each}
      </div>
      {#if session.localLogin}<div class="or muted small">or with a password</div>{/if}
    {/if}
    {#if !session.localLogin}
      <p class="muted small">Password sign-in is turned off on this server.</p>
    {:else}
    <form class="stack" onsubmit={submit}>
      {#if !needCode}
        <label class="field">Username
          <input name="username" autocomplete="username" required bind:value={username} />
        </label>
        <label class="field">Password
          <input name="password" type="password" autocomplete="current-password" required bind:value={password} />
        </label>
      {:else if !useRecovery}
        <p class="muted">Enter the 6-digit code from your authenticator app.</p>
        <!-- REQ: API-003 (issue #64) — in a quoted attribute Svelte reads `{6}` as an expression, so the pattern is one. -->
        <label class="field">Code
          <input name="totp" inputmode="numeric" autocomplete="one-time-code" pattern={"[0-9]{6}"} maxlength="6" required bind:value={totp} />
        </label>
        <button type="button" class="link" onclick={() => (useRecovery = true)}>Use a recovery code instead</button>
      {:else}
        <label class="field">Recovery code
          <input name="recovery" autocomplete="off" required bind:value={recovery} placeholder="xxxxx-xxxxx" />
        </label>
        <button type="button" class="link" onclick={() => (useRecovery = false)}>Use the app code instead</button>
      {/if}
      <ErrorNote {error} />
      <button class="primary" type="submit" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
      <HelpButton id="password-reset" />
    </form>
    {/if}
  {/if}
</AuthShell>

<style>
  .providers {
    display: grid;
    gap: 8px;
  }
  .provider {
    display: block;
    text-align: center;
    font-weight: 600;
    padding: 9px 12px;
  }
  .or {
    text-align: center;
  }
</style>
