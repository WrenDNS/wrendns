<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: CLU-003, API-015 (ADR-045, owner decision 2026-12-29) — a change that gives admin rights, made on a
  // node that isn't the primary, needs the user's password. The API client asks through this dialog and
  // sends the change again; the form behind it keeps its input.
  import { flushSync } from 'svelte';
  import { whenPasswordNeeded, type ApiError, type PasswordAsk } from '../api';
  import { session } from '../session.svelte';

  let dialog = $state<HTMLDialogElement>();
  let password = $state('');
  let why = $state<ApiError | null>(null);
  let what = $state('');
  type Answer = Awaited<ReturnType<PasswordAsk>>;
  let answer: ((a: Answer) => void) | undefined;

  $effect(() => {
    whenPasswordNeeded((e, change) => {
      answer?.('replaced'); // one question at a time: the older change ends and says so
      why = e;
      what = change;
      password = '';
      flushSync(); // the field must be there for the dialog to focus it
      if (!dialog?.open) dialog?.showModal();
      return new Promise((resolve) => (answer = resolve));
    });
    return () => whenPasswordNeeded(undefined);
  });

  function done(a: Answer) {
    const f = answer;
    answer = undefined;
    password = '';
    why = null;
    dialog?.close();
    f?.(a);
  }
  function confirm(e: SubmitEvent) {
    e.preventDefault();
    if (password) done({ password });
  }
  const problem = $derived(why && (why.reason === 'wrong' || why.status === 429) ? why : null);
</script>

<!-- Escape closes the dialog: that is a cancel. -->
<dialog bind:this={dialog} class="card password-prompt" aria-labelledby="password-prompt-title" data-testid="password-prompt" onclose={() => answer && done('cancelled')}>
  <!-- Only while it asks: a closed dialog leaves no password field in the page. -->
  {#if why}
    <form onsubmit={confirm}>
      <h2 id="password-prompt-title">Confirm with your password</h2>
      <p data-testid="password-prompt-what"><strong>{what}</strong></p>
      <p class="muted small">
        This change gives admin rights or concerns how people sign in, and you are on a node that isn't the primary.
        The primary checks your password before it makes the change.
      </p>
      {#if problem}
        <div class="notice bad" role="alert" data-testid="password-prompt-error">
          {problem.reason === 'wrong' ? 'The password is wrong. Nothing was changed.' : problem.message}
        </div>
      {/if}
      <label class="small">Password for {session.user?.username}
        <!-- svelte-ignore a11y_autofocus -->
        <input type="password" autocomplete="current-password" autofocus required bind:value={password} data-testid="password-prompt-input" />
      </label>
      <div class="row mt2">
        <button class="primary" disabled={!password} data-testid="password-prompt-ok">Confirm</button>
        <button type="button" onclick={() => done('cancelled')} data-testid="password-prompt-cancel">Cancel</button>
      </div>
    </form>
  {/if}
</dialog>

<style>
  .password-prompt {
    margin: auto;
    max-width: min(28rem, calc(100vw - 2rem));
    color: inherit;
  }
  .password-prompt::backdrop {
    background: color-mix(in srgb, var(--bg) 70%, transparent);
  }
</style>
