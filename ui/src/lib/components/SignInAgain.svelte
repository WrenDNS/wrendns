<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-917, API-918 - "Confirm it's you": the sign-in of the last 10 minutes that a change needs; then it goes on.
  import { ApiError, api } from '../api';
  import { session, signedIn } from '../session.svelte';
  import { uiData } from '../ui-data.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import ProofFields from './ProofFields.svelte';

  let {
    testId,
    passwordTestId,
    codeTestId,
    onDone,
    onCancel,
  }: { testId: string; passwordTestId: string; codeTestId: string; onDone: (password: string) => void; onCancel: () => void } = $props();

  let password = $state('');
  let totp = $state('');
  let needTotp = $state(false);
  let busy = $state(false);
  let error = $state<unknown>(null);

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    const user = session.user?.username;
    if (!user) return;
    busy = true;
    error = null;
    try {
      signedIn(await api.login({ username: user, password, totp: totp || undefined }));
      onDone(password);
    } catch (x) {
      if (x instanceof ApiError && x.code === 'totp_required') needTotp = true;
      else error = x;
    } finally {
      busy = false;
    }
  }
</script>

<form class="notice warn" onsubmit={submit} data-testid={testId}>
  <strong>Confirm it's you.</strong> This needs a sign-in from the last 10 minutes.
  <ProofFields bind:password bind:totp showCode={needTotp} {passwordTestId} {codeTestId} />
  <ErrorNote {error} />
  <div class="row">
    <button class="primary" disabled={busy || !password} data-testid={`${testId}-go`}>Sign in again and go on</button>
    <button type="button" onclick={onCancel}>Cancel</button>
  </div>
  <p class="muted small">{uiData.companionNames.sso}</p>
</form>
