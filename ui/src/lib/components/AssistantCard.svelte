<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: AGT-904, API-913 (T59.2, ADR-1149; design sections 5, 9 and 11) — Settings → Assistant: the
  // owner's Anthropic key (write-only, a fresh sign-in), on and off, the default model and effort, the
  // monthly cap (raising it needs a fresh sign-in), the per-person daily budget, the conversation
  // budget, retention, placeholders by default and viewers; this month's usage and the price table.
  // Admins change it from the node's own network; operators and relayed sessions see it read-only.
  // While it is on, every budget must hold one call's largest reservation (the floors the node reports);
  // the card says which value is too small before the server refuses it. This node's two opt-ins for the
  // cloud relay (chat, approve) are a guarded change (`assistant-remote`), never made through the relay.
  import { onMount } from 'svelte';
  import { api, ApiError, type S } from '../api';
  import { refreshGuarded } from '../guarded.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import GuardedChange from './GuardedChange.svelte';
  import HelpButton from './HelpButton.svelte';
  import SecretField from './SecretField.svelte';

  type Draft = {
    enabled: boolean;
    model: string;
    effort: string;
    // A number input bound with `bind:value` holds a number once typed into, a string before.
    monthly_cap_usd: string | number;
    daily_budget_usd: string | number;
    conversation_budget_usd: string | number;
    retention_days: string | number;
    pseudonymize: boolean;
    viewers: boolean;
  };

  let view = $state<S['AssistantSettingsView'] | null>(null);
  let draft = $state<Draft | null>(null);
  let loadError = $state<unknown>(null);
  let error = $state<unknown>(null);
  let saved = $state('');
  let busy = $state(false);
  let remoteChat = $state(false);
  let remoteApprove = $state(false);

  const num = (v: unknown) => (typeof v === 'number' ? String(v) : '');
  const txt = (v: string | number | null | undefined) => String(v ?? '').trim();
  const usd = (n: number | null | undefined) => (n == null ? '—' : `$${n.toFixed(n < 1 ? 4 : 2)}`);

  async function load() {
    try {
      const v = await api.assistantSettings();
      const s = (v.settings ?? {}) as Record<string, unknown>;
      view = v;
      draft = {
        enabled: s.enabled === true,
        model: String(s.model ?? 'claude-sonnet-5-5'),
        effort: String(s.effort ?? 'medium'),
        monthly_cap_usd: num(s.monthly_cap_usd),
        daily_budget_usd: num(s.daily_budget_usd),
        conversation_budget_usd: num(s.conversation_budget_usd) || '0.5',
        retention_days: num(s.retention_days) || '30',
        pseudonymize: s.pseudonymize !== false,
        viewers: s.viewers === true,
      };
      remoteChat = v.status.remoteChat;
      remoteApprove = v.status.remoteApprove;
      loadError = null;
    } catch (e) {
      loadError = e;
    }
  }
  $effect(() => {
    void load();
  });
  onMount(() => void refreshGuarded());

  /** REQ: AGT-904 — the values below one call's largest reservation, while the assistant is on. */
  const floorProblems = $derived.by(() => {
    if (!view || !draft || !draft.enabled) return [] as string[];
    const out: string[] = [];
    const floor = view.status.callFloorUsd;
    const cap = txt(draft.monthly_cap_usd) ? Number(draft.monthly_cap_usd) : null;
    const daily = txt(draft.daily_budget_usd) ? Number(draft.daily_budget_usd) : cap != null ? cap * 0.2 : null;
    if (cap != null && cap < floor) out.push(`the monthly cap is below one call's reservation of $${floor.toFixed(3)}`);
    else if (daily != null && daily < floor)
      out.push(txt(draft.daily_budget_usd)
        ? `each person's daily budget is below one call's reservation of $${floor.toFixed(3)}`
        : `the default daily budget (20 % of the cap, $${daily.toFixed(2)}) is below one call's reservation of $${floor.toFixed(3)}: set a daily budget, or a cap of at least $${(floor * 5).toFixed(3)}`);
    if (Number(draft.conversation_budget_usd) < view.status.conversationFloorUsd)
      out.push(`one conversation's budget is below one call on Claude Opus 5.5 ($${view.status.conversationFloorUsd.toFixed(2)})`);
    return out;
  });
  /** REQ: AGT-904 (#367) — warn when the 10% offline allowance is smaller than one reservation. */
  const allowanceBelowFloor = $derived.by(() => {
    if (!view || !draft || !draft.enabled) return null;
    const floor = view.status.callFloorUsd;
    const cap = txt(draft.monthly_cap_usd) ? Number(draft.monthly_cap_usd) : null;
    if (cap == null || cap < floor || cap * 0.1 >= floor) return null;
    return { cap, allowance: cap * 0.1, floor, minCap: floor * 10 };
  });
  const remoteDirty = $derived(!!view && (remoteChat !== view.status.remoteChat || remoteApprove !== view.status.remoteApprove));

  const editable = $derived(view?.canEdit === true);
  const fileSet = (k: string) => view?.setByFile.includes(k) === true;

  async function save() {
    if (!draft) return;
    busy = true;
    error = null;
    saved = '';
    const body: Record<string, unknown> = {
      enabled: draft.enabled,
      model: draft.model,
      effort: draft.effort,
      conversation_budget_usd: Number(draft.conversation_budget_usd),
      retention_days: Number(draft.retention_days),
      pseudonymize: draft.pseudonymize,
      viewers: draft.viewers,
    };
    if (txt(draft.monthly_cap_usd)) body.monthly_cap_usd = Number(draft.monthly_cap_usd);
    if (txt(draft.daily_budget_usd)) body.daily_budget_usd = Number(draft.daily_budget_usd);
    try {
      await api.putAssistantSettings(body);
      saved = 'Saved. Every node applies it within a few seconds.';
      await load();
    } catch (e) {
      error = e;
    } finally {
      busy = false;
    }
  }

  const reauth = $derived(error instanceof ApiError && error.code === 'reauth_required');
</script>

<section class="card" data-testid="assistant-card">
  <h3>Assistant <HelpButton id="assistant-settings" /></h3>
  <p class="muted small">
    A chat that reads this cluster's query log, Explain and settings as you, finds the cause of a problem and proposes
    changes you approve. It uses your own Anthropic API key and costs nothing until it is on, has a key and has a monthly
    cap. What it sends is processed under <a href={view?.termsUrl ?? 'https://www.anthropic.com/legal/commercial-terms'} target="_blank" rel="noopener noreferrer">your agreement with Anthropic</a>.
  </p>
  {#if loadError}
    <ErrorNote error={loadError} />
  {:else if view && draft}
    {#if !editable}
      <p class="small" data-testid="assistant-readonly">
        Read-only here: only an admin changes these settings, from the node's own network.
      </p>
    {/if}
    <h4>API key</h4>
    <p class="small muted">
      Use a key of its own, in its own Anthropic workspace with a spend limit set in the Anthropic Console: a second cap the
      node can't get wrong. Setting or replacing it needs a sign-in from the last 10 minutes. It is never shown again, never
      logged, and never sent anywhere but api.anthropic.com.
    </p>
    <div data-setting="assistant.anthropic_key">
      <SecretField label="Anthropic API key" testid="assistant-key" reference="assistant.anthropic_key"
        onreference={() => {}} canSet={editable} onsaved={load} />
    </div>
    <p class="small" data-testid="assistant-key-state">{view.keyStored ? 'A key is stored.' : 'No key is stored.'}</p>

    <h4>Settings</h4>
    <fieldset disabled={!editable || busy} class="grid">
      <label data-setting="assistant.enabled">
        <input type="checkbox" bind:checked={draft.enabled} disabled={fileSet('enabled')} data-testid="assistant-enabled" />
        On (needs a monthly cap)
      </label>
      <label data-setting="assistant.model">Default model
        <select bind:value={draft.model} disabled={fileSet('model')} data-testid="assistant-model">
          <option value="claude-sonnet-5-5">Claude Sonnet 5.5</option>
          <option value="claude-opus-5-5">Claude Opus 5.5 (for hard cases, about twice the cost)</option>
        </select>
      </label>
      <label data-setting="assistant.effort">Default effort
        <select bind:value={draft.effort} disabled={fileSet('effort')} data-testid="assistant-effort">
          <option value="low">Low</option>
          <option value="medium">Medium</option>
          <option value="high">High</option>
        </select>
      </label>
      <label data-setting="assistant.monthly_cap_usd">Monthly cap (US dollars)
        <input type="number" min="0" max="10000" step="0.01" bind:value={draft.monthly_cap_usd} disabled={fileSet('monthly_cap_usd')}
          placeholder="none" data-testid="assistant-cap" />
      </label>
      <label data-setting="assistant.daily_budget_usd">Each person's daily budget (US dollars)
        <input type="number" min="0" step="0.01" bind:value={draft.daily_budget_usd} disabled={fileSet('daily_budget_usd')}
          placeholder={view.dailyBudgetEffectiveUsd != null ? `20 % of the cap: ${view.dailyBudgetEffectiveUsd.toFixed(2)}` : '20 % of the cap'}
          data-testid="assistant-daily" />
      </label>
      <label data-setting="assistant.conversation_budget_usd">One conversation's budget (US dollars)
        <input type="number" min="0.05" max="10" step="0.05" bind:value={draft.conversation_budget_usd} disabled={fileSet('conversation_budget_usd')}
          data-testid="assistant-conversation" />
      </label>
      <label data-setting="assistant.retention_days">Keep conversations (days)
        <input type="number" min="0" max="90" step="1" bind:value={draft.retention_days} disabled={fileSet('retention_days')}
          data-testid="assistant-retention" />
      </label>
      <label data-setting="assistant.pseudonymize">
        <input type="checkbox" bind:checked={draft.pseudonymize} disabled={fileSet('pseudonymize')} data-testid="assistant-pseudonymize" />
        Placeholders for device names and addresses by default
      </label>
      <label data-setting="assistant.viewers">
        <input type="checkbox" bind:checked={draft.viewers} disabled={fileSet('viewers')} data-testid="assistant-viewers" />
        Viewers may ask questions (they never approve changes)
      </label>
    </fieldset>
    <p class="small muted" data-testid="assistant-floor">
      One call reserves up to {usd(view.status.callFloorUsd)} (16,000 output tokens on each of a refusal fallback's two attempts, at the dearest rate): while it is on, the
      monthly cap and each person's daily budget must hold at least that, and a conversation budget at least
      {usd(view.status.conversationFloorUsd)}.
    </p>
    {#if floorProblems.length}
      <div class="notice warn small" role="status" data-testid="assistant-floor-warning">
        Every call would be refused: {floorProblems.join('; ')}.
      </div>
    {/if}
    {#if allowanceBelowFloor}
      <div class="notice small" role="note" data-testid="assistant-allowance-note">
        With a monthly cap below ${allowanceBelowFloor.minCap.toFixed(2)}, this node's 10 % offline allowance
        (${allowanceBelowFloor.allowance.toFixed(2)}) is smaller than one call's reservation
        ({usd(allowanceBelowFloor.floor)}), so calls pause while the primary is unreachable.
      </div>
    {/if}
    {#if view.setByFile.length}
      <p class="small muted">Set by the configuration file: {view.setByFile.join(', ')}.</p>
    {/if}
    {#if editable}
      <div class="row-actions">
        <button type="button" class="btn primary" onclick={save} disabled={busy} data-testid="assistant-save">Save</button>
      </div>
    {/if}
    {#if reauth}
      <p class="small" data-testid="assistant-reauth">Raising the monthly cap needs a sign-in from the last 10 minutes: sign out, sign in again, then save.</p>
    {/if}
    {#if error}<ErrorNote {error} />{/if}
    {#if saved}<p class="small" data-testid="assistant-saved">{saved}</p>{/if}

    <h4>Through the remote connection</h4>
    <div data-testid="assistant-remote">
      <p class="small muted">
        This node's own switches for using the assistant when you are signed in through WrenDNS Cloud. Both are off until
        you turn them on here, from the node's own network, after a fresh sign-in; they can never be turned on through the
        remote connection itself.
      </p>
      <label class="small" data-setting="api.assistant_remote_chat">
        <input type="checkbox" bind:checked={remoteChat} disabled={!editable} data-testid="assistant-remote-chat"
          onchange={() => { if (!remoteChat) remoteApprove = false; }} />
        Chat with the assistant through the remote connection
      </label>
      <label class="small" data-setting="api.assistant_remote_approve">
        <input type="checkbox" bind:checked={remoteApprove} disabled={!editable || !remoteChat} data-testid="assistant-remote-approve" />
        Approve its proposals through the remote connection (needs chat)
      </label>
      {#if editable}
        <GuardedChange id="assistant-remote" label="Assistant through the remote connection"
          value={{ remote_chat: remoteChat, remote_approve: remoteApprove }} disabled={!remoteDirty} onDone={load} />
      {/if}
    </div>

    <h4>Usage</h4>
    <div class="notice warn small" role="note" data-testid="assistant-per-node">
      For now the monthly cap and each person's daily budget are counted on each node separately, in memory: every node
      may spend up to the cap, and a restart (an upgrade too) starts its count again. Until the cluster-wide count lands,
      set a spend limit in the Anthropic Console as the cap that holds.
    </div>
    <p class="small" data-testid="assistant-usage">
      {view.status.usage.month}: {usd(view.status.usage.monthSpentUsd)} spent on this node since it started, of
      {txt(draft.monthly_cap_usd) ? usd(Number(draft.monthly_cap_usd)) : 'no cap'}{#if view.status.usage.monthReservedUsd > 0},
        {usd(view.status.usage.monthReservedUsd)} reserved by running calls{/if}.
      {#if view.status.usage.allowanceInUse}
        <span data-testid="assistant-allowance">The primary can't be reached: this node is spending its local allowance (10 % of the cap, once a month), {usd(view.status.usage.allowanceSpentUsd)} so far.</span>
      {/if}
    </p>
    {#if view.status.usage.today.length}
      <table class="small" data-testid="assistant-today">
        <thead><tr><th>Person (user ID)</th><th>Today</th></tr></thead>
        <tbody>
          {#each view.status.usage.today as d (d.person)}<tr><td>{d.person}</td><td>{usd(d.spentUsd)}</td></tr>{/each}
        </tbody>
      </table>
    {/if}
    <details class="small">
      <summary>Prices the node counts with (checked {view.status.pricesChecked})</summary>
      {#if view.status.pricesStale}
        <p data-testid="assistant-prices-stale">This table is more than 180 days old: rely on the spend limit in the Anthropic Console.</p>
      {/if}
      <table data-testid="assistant-prices">
        <thead><tr><th>Model</th><th>Input</th><th>Cache write</th><th>Cache read</th><th>Output</th></tr></thead>
        <tbody>
          {#each view.status.prices as p (p.model)}
            <tr><td><code>{p.model}</code></td><td>{p.input}</td><td>{p.cacheWrite}</td><td>{p.cacheRead}</td><td>{p.output}</td></tr>
          {/each}
        </tbody>
      </table>
      <p class="muted">US dollars per million tokens. A model not in the table, or a fallback after a refusal, is counted at the highest rate.</p>
    </details>
  {/if}
</section>

<style>
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(16rem, 1fr));
    gap: 0.5rem 1rem;
    border: 0;
    padding: 0;
    margin: 0;
  }
  .grid label {
    display: flex;
    flex-direction: column;
    gap: 0.2rem;
  }
  .grid label:has(input[type='checkbox']) {
    flex-direction: row;
    align-items: center;
  }
</style>
