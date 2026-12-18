<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-910, CLU-902 (T43.7; ADR-1124 points 12 to 15 and 20, design 8.4) — the plan before the
  // click: from and to per node, the release notes and the index's date, the order (the primary last,
  // handing over first or updated in place), the nodes not updated with their step, offline and
  // maintenance as warnings, the blockers that disable the start, the bake (1 to 60 minutes, 5 by
  // default), a reason, the DNS-gap acknowledgement on a single node, and the proof at the click.
  // Operators read the plan; only an admin starts.
  import { api, ApiError, type S } from '../../api';
  import { can } from '../../session.svelte';
  import { howFor, noteStarted, say, updates } from '../../updates.svelte';
  import CopyBox from '../CopyBox.svelte';
  import HelpButton from '../HelpButton.svelte';
  import ProofBlock from './ProofBlock.svelte';
  import { MANUAL_SKIPS, blockerText, problemText, skipText } from './text';

  let { newer = false, onstarted }: { newer?: boolean; onstarted: () => void } = $props();

  let plan = $state<S['UpdatePlan'] | null>(null);
  let loading = $state(true);
  let error = $state<unknown>(null);
  let note = $state<unknown>(null);
  let bakeMin = $state(5);
  let reason = $state('');
  let ack = $state(false);

  async function load() {
    loading = true;
    error = null;
    try {
      plan = await api.updatePlan();
    } catch (e) {
      plan = null;
      error = e;
    } finally {
      loading = false;
    }
  }
  $effect(() => {
    void load();
  });

  const nodeOf = (id: string) => updates.overview?.nodes.find((n) => n.node === id);
  const name = (id: string) => nodeOf(id)?.site || id;
  const kindWord: Record<string, string> = { canary: 'canary', replica: 'replica', witness: 'witness', primary: 'primary' };
  const notUpdated = $derived(plan?.skipped.filter((s) => !s.warning) ?? []);
  const warnings = $derived(plan?.skipped.filter((s) => s.warning) ?? []);
  const bakeOk = $derived(Number.isInteger(bakeMin) && bakeMin >= 1 && bakeMin <= 60);
  const reasonOk = $derived(reason.trim().length <= 200);
  const ready = $derived(!!plan && plan.blockers.length === 0 && plan.steps.length > 0 && bakeOk && reasonOk && (!plan.dnsGap || ack));

  const fields = () => ({
    planId: plan?.planId ?? '',
    bakeSecs: bakeMin * 60,
    reason: reason.trim() || undefined,
    acknowledgeDnsGap: plan?.dnsGap ? ack : undefined,
  });

  async function start(proof: S['UpdateProofRequest']) {
    if (!plan) return;
    noteStarted(await api.updateStart({ ...fields(), ...proof }));
    onstarted();
  }

  // A plan that went stale (the index, the members or their versions changed) is made again.
  function failed(e: unknown) {
    if (e instanceof ApiError && e.code === 'plan_stale') {
      note = e;
      void load();
    }
  }
</script>

<section class="plan" data-testid="update-plan">
  {#if newer}
    <p class="notice small" data-testid="update-newer">{say('plan_newer')}</p>
  {/if}
  {#if note}<p class="notice warn small" data-testid="update-plan-note">{problemText(note)}</p>{/if}
  {#if loading && !plan}
    <p class="muted">Asking the primary for the plan…</p>
  {:else if error}
    <p class="notice bad" role="alert" data-testid="update-plan-error">{problemText(error)}</p>
  {:else if plan}
    <h3>Version {plan.targetVersion} <span class="muted small">({plan.channel} channel)</span><HelpButton id="update-rollout" /></h3>
    <p class="small" data-testid="update-plan-release">
      {#if plan.notesUrl?.startsWith('https://')}<a href={plan.notesUrl} target="_blank" rel="noreferrer">Release notes</a> ·{/if}
      release index of <span data-testid="update-plan-date">{plan.date}</span> · planned by {name(plan.primary)}, the primary
    </p>

    {#if plan.blockers.length}
      <div class="notice bad" role="alert" data-testid="update-blockers">
        <strong>The update can't start now.</strong>
        <ul>
          {#each plan.blockers as b (b)}<li data-testid="update-blocker" data-reason={b}>{blockerText(b)}</li>{/each}
        </ul>
      </div>
    {/if}

    <h4>In this order</h4>
    {#if plan.steps.length}
      <ol class="steps" data-testid="update-order">
        {#each plan.steps as s (s.node)}
          <li data-testid="update-step" data-node={s.node} data-kind={s.kind}>
            <strong>{name(s.node)}</strong> <span class="muted">({kindWord[s.kind] ?? s.kind})</span>:
            <span data-testid="update-step-versions">{s.from} → {plan.targetVersion}</span>
            {#if s.kind === 'primary'}
              <span class="small muted" data-testid="update-step-primary">
                {s.inPlace ? 'last; updates in place: writes pause for about a minute' : 'last; hands over its role first'}
              </span>
            {/if}
          </li>
        {/each}
      </ol>
    {:else}
      <p class="muted small">No node is updated from here.</p>
    {/if}

    {#if warnings.length}
      <h4>Warnings</h4>
      <ul class="small" data-testid="update-warnings">
        {#each warnings as w (w.node)}
          <li class="warn-text" data-testid="update-warning" data-reason={w.reason}><strong>{name(w.node)}</strong> is {skipText(w.reason)}.</li>
        {/each}
      </ul>
    {/if}

    {#if notUpdated.length}
      <h4>Not updated from here</h4>
      <ul class="skips small" data-testid="update-skips">
        {#each notUpdated as k (k.node)}
          {@const n = nodeOf(k.node)}
          <li data-testid="update-skip" data-node={k.node} data-reason={k.reason}>
            <strong>{name(k.node)}</strong>: {skipText(k.reason)}.
            {#if MANUAL_SKIPS.has(k.reason) && n}
              {@const h = howFor(n)}
              <div data-testid="update-skip-how">{h.text}</div>
              <CopyBox cmd={h.cmd} testid="update-skip-cmd" />
            {/if}
          </li>
        {/each}
      </ul>
    {/if}

    {#if can('admin')}
      <h4>Start</h4>
      <label class="field">Bake time per node (minutes)
        <input type="number" min="1" max="60" step="1" bind:value={bakeMin} aria-label="Bake time per node (minutes)" data-testid="update-bake" />
      </label>
      <p class="muted small">{say('plan_bake')}</p>
      {#if !bakeOk}<p class="notice bad small" role="alert">{say('problem:invalid_parameter:bakeSecs')}</p>{/if}
      <label class="field">Why (kept in the audit log)
        <input bind:value={reason} maxlength="200" placeholder="optional" aria-label="Reason" data-testid="update-reason" />
      </label>
      <p class="muted small">{say('plan_reason')}</p>
      {#if plan.dnsGap}
        <div class="notice warn small" data-testid="update-dns-gap">
          {say('plan_dns_gap')}
          <label class="check">
            <input type="checkbox" bind:checked={ack} data-testid="update-dns-gap-ack" />
            I understand DNS stops during the restart
          </label>
        </div>
      {/if}
      <ProofBlock operation="start" label="Start update" disabled={!ready} begin={fields} run={start} onfail={failed} />
    {:else}
      <p class="muted small" data-testid="update-admin-only">{say('plan_admin_only')}</p>
    {/if}
  {/if}
</section>

<style>
  .steps,
  .skips {
    display: grid;
    gap: var(--space-2);
    padding-left: var(--space-4);
  }
  .field {
    display: grid;
    gap: var(--space-1);
    max-width: 320px;
    margin-top: var(--space-2);
  }
  .check {
    display: flex;
    gap: var(--space-2);
    align-items: flex-start;
    margin-top: var(--space-2);
  }
  h4 {
    margin: var(--space-3) 0 var(--space-1);
  }
</style>
