<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-902, API-910 (T27.13, T43.7; ADR-1124 point 18) — the password and authenticator code an
  // admin types to prove it is them: the reauth block of a guarded change, and the proof at an update's
  // click. The values stay in the caller's state for the one request and are cleared by it; nothing here
  // stores or logs them.
  import { session } from '../session.svelte';

  let {
    password = $bindable(''),
    totp = $bindable(''),
    showCode = false,
    passwordTestId = 'proof-password',
    codeTestId = 'proof-code',
  }: {
    password?: string;
    totp?: string;
    showCode?: boolean;
    passwordTestId?: string;
    codeTestId?: string;
  } = $props();
</script>

<div class="fields">
  <label class="small">Password for {session.user?.username}
    <input type="password" autocomplete="current-password" bind:value={password} aria-label="Your password" data-testid={passwordTestId} />
  </label>
  {#if showCode}
    <label class="small">Authenticator code
      <input bind:value={totp} inputmode="numeric" autocomplete="one-time-code" aria-label="Authenticator code" data-testid={codeTestId} />
    </label>
  {/if}
</div>

<style>
  .fields {
    display: grid;
    gap: var(--space-2);
    max-width: 420px;
    margin: var(--space-2) 0;
  }
  label {
    display: grid;
    gap: var(--space-1);
  }
</style>
