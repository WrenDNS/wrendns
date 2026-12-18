<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-910, CLU-902 (T43.7; ADR-1124 points 13, 15, 17 and 20, design 6.7, 8.4) — the rollout
  // per node (waiting, downloading, checking, restarting, starting, baking with the time left and the
  // guard's readings, updated, restored and why, failed with the helper's code in words, skipped and
  // why), read every 5 s; Cancel while it runs. Stopped: the notice with the restore reason, who runs
  // what and the nodes still on the old version, Retry and Continue without this node (the proof again),
  // Cancel, and Update to the newer build after `index_moved`.
  import { api, type S } from '../../api';
  import { can } from '../../session.svelte';
  import { poll } from '../../poll';
  import { bakeLeft, clock, refreshUpdates, rolloutReason, say, stepTone, stepWord, updates } from '../../updates.svelte';
  import HelpButton from '../HelpButton.svelte';
  import ProofBlock from './ProofBlock.svelte';
  import { codeText, problemText } from './text';

  let { onnewer }: { onnewer: () => void } = $props();

  let nowS = $state(Math.floor(Date.now() / 1000));
  let cluster = $state<S['ClusterView'] | null>(null);
  async function tick() {
    nowS = Math.floor(Date.now() / 1000);
    await refreshUpdates();
    try {
      cluster = await api.cluster();
    } catch {
      cluster = null;
    }
  }
  $effect(() => poll(tick, 5000));
  // The bake's time left moves every second between reads.
  $effect(() => {
    const t = setInterval(() => (nowS = Math.floor(Date.now() / 1000)), 1000);
    return () => clearInterval(t);
  });

  const o = $derived(updates.overview);
  // REQ: API-910 (#339) - until the status carries a rollout just started, the start answer's.
  const r = $derived(o?.rollout ?? updates.started ?? null);
  const nodeOf = (id: string) => o?.nodes.find((n) => n.node === id);
  const name = (id: string) => nodeOf(id)?.site || id;
  const guardOf = (id: string) => cluster?.nodes.find((n) => n.nodeId === id || (id === 'local' && n.thisNode));

  // The step that stopped the rollout: the last one that ended badly.
  const BAD = ['failed', 'restored', 'restore_failed', 'timed_out'];
  const stoppedAt = $derived(r?.state === 'stopped' ? ([...r.steps].reverse().find((s) => BAD.includes(s.state)) ?? null) : null);
  const onTarget = $derived(o && r ? o.nodes.filter((n) => n.version === r.targetVersion) : []);
  const onOld = $derived(o && r ? o.nodes.filter((n) => n.version !== r.targetVersion) : []);
  const versions = $derived([...new Set(onOld.map((n) => n.version))]);
  const retryable = (s: S['UpdateStepInfo']) =>
    ['failed', 'restored', 'timed_out'].includes(s.state) || (s.state === 'skipped' && (s.code === 'offline' || s.code === 'maintenance' || s.code === 'node_offline' || s.code === 'node_maintenance'));
  const skippable = (s: S['UpdateStepInfo']) => ['failed', 'restored', 'restore_failed', 'timed_out'].includes(s.state);
  const indexMoved = $derived(r?.reason === 'index_moved');
  const canCancel = $derived(!!r && ['running', 'paused', 'stopped'].includes(r.state));

  /** Which node's proof form is open, and for what. */
  let asking = $state<{ node: string; op: 'retry' | 'skip' } | null>(null);
  let busy = $state(false);
  let error = $state<unknown>(null);
  let done = $state('');

  async function act(op: 'retry' | 'skip', node: string, proof: S['UpdateProofRequest']) {
    if (op === 'retry') await api.updateRetry(node, proof);
    else await api.updateSkip(node, proof);
    asking = null;
    done = say(op === 'retry' ? 'progress_retrying' : 'progress_skipping', { node: name(node) });
    await refreshUpdates();
  }

  async function cancel() {
    busy = true;
    error = null;
    try {
      await api.updateCancel();
      done = say('progress_cancelled');
      await refreshUpdates();
    } catch (e) {
      error = e;
    } finally {
      busy = false;
    }
  }

  const stateWord: Record<string, string> = {
    running: 'running',
    paused: 'paused',
    stopped: 'stopped',
    cancelled: 'cancelled',
    finished: 'finished',
    finished_with_skips: 'finished, with nodes skipped',
  };
  /** The sentence for the step that stopped it (design 8.4's notice). */
  function stopSentence(s: S['UpdateStepInfo']): string {
    const n = nodeOf(s.node);
    const why = codeText(s.code);
    const v = n?.version ?? 'its previous version';
    if (s.state === 'restored') return `${name(s.node)} failed its check${why ? ` (${why})` : ''} and is back on ${v}.`;
    if (s.state === 'restore_failed')
      return `${name(s.node)} failed${why ? ` (${why})` : ''} and its previous build could not be put back: see its health note, and run sudo wrendns self-update --rollback on it.`;
    if (s.state === 'timed_out') return `${name(s.node)} did not reach its bake within 20 minutes and still runs ${v}.`;
    return `${name(s.node)}'s update failed${why ? ` (${why})` : ''}; it still runs ${v}.`;
  }
  const list = (xs: string[]) => (xs.length <= 1 ? (xs[0] ?? '') : `${xs.slice(0, -1).join(', ')} and ${xs[xs.length - 1]}`);
</script>

<section class="progress" data-testid="update-progress" aria-live="polite">
  {#if !r}
    <p class="muted">No update is under way.</p>
  {:else}
    <h3>
      {r.targetVersion}: <span data-testid="update-rollout-state" data-state={r.state}>{stateWord[r.state] ?? r.state}</span>
      <HelpButton id="update-rollout" /><HelpButton id="update-codes" />
    </h3>
    <p class="small muted" data-testid="update-rollout-by">
      Started by {r.by}{r.entryNode ? ` on ${name(r.entryNode)}` : ''}{r.why ? `: ${r.why}` : ''}. Each node bakes {Math.round(r.bakeSecs / 60)} minute{r.bakeSecs === 60 ? '' : 's'}.
    </p>
    {#if r.state === 'paused'}
      <p class="notice small" data-testid="update-paused">Paused: {rolloutReason(r.reason)}. {say('progress_paused')}</p>
    {/if}

    {#if r.state === 'stopped'}
      <div class="notice warn" role="alert" data-testid="update-stopped">
        <strong>Update stopped.</strong>
        {#if stoppedAt}<span data-testid="update-stopped-why">{stopSentence(stoppedAt)}</span>{:else}{rolloutReason(r.reason)}.{/if}
        <span data-testid="update-who-runs-what">
          {#if onTarget.length}{list(onTarget.map((n) => name(n.node)))} {onTarget.length === 1 ? 'runs' : 'run'} {r.targetVersion}; {/if}
          {#if onOld.length}{list(onOld.map((n) => name(n.node)))} still {onOld.length === 1 ? 'runs' : 'run'} {list(versions)}.{/if}
        </span>
        {say('progress_mixed')}
      </div>
      {#if indexMoved && can('admin')}
        <button class="primary" onclick={onnewer} data-testid="update-newer-build">Update to the newer build</button>
      {/if}
    {/if}

    <ol class="steps" data-testid="update-steps">
      {#each r.steps as s (s.node)}
        {@const g = guardOf(s.node)}
        <li data-testid="update-progress-step" data-node={s.node} data-state={s.state}>
          <strong>{name(s.node)}</strong>{s.primary ? ' (primary)' : ''}:
          <span class="badge {stepTone(s.state)}" data-testid="update-progress-word">{stepWord(s, nodeOf(s.node), nowS)}</span>
          {#if s.code && s.state !== 'updated'}<span class="small" data-testid="update-progress-why"> {codeText(s.code)}</span>{/if}
          {#if s.state === 'baking'}
            {@const left = bakeLeft(s, nowS, r.bakeSecs)}
            {#if left !== null}
              <div class="bar" role="progressbar" aria-label="Bake time left for {name(s.node)}" aria-valuemin="0" aria-valuemax={r.bakeSecs} aria-valuenow={left}>
                <div class="fill" style="width: {Math.max(0, Math.min(100, ((r.bakeSecs - left) / r.bakeSecs) * 100))}%"></div>
              </div>
            {/if}
            {#if g}
              <div class="small muted" data-testid="update-guard">
                {g.ready ? 'ready' : 'not ready'} · {g.servfailPercent.toFixed(1)}% SERVFAIL · configuration {g.configLag ? `${g.configLag} behind` : 'in sync'}{g.restarts ? ` · ${g.restarts} restarts` : ''}{left !== null ? ` · ${clock(left)} left` : ''}
              </div>
            {/if}
          {/if}
          {#if r.state === 'stopped' && can('admin') && !asking}
            <div class="acts">
              {#if retryable(s) && !indexMoved}
                <button onclick={() => (asking = { node: s.node, op: 'retry' })} data-testid="update-retry">Retry {name(s.node)}</button>
              {/if}
              {#if skippable(s)}
                <button onclick={() => (asking = { node: s.node, op: 'skip' })} data-testid="update-skip">Continue without {name(s.node)}</button>
              {/if}
            </div>
          {/if}
          {#if asking && asking.node === s.node}
            {@const a = asking}
            <div class="ask" data-testid="update-ask" data-op={a.op}>
              <p class="small">{say(a.op === 'retry' ? 'progress_retry' : 'progress_skip', { node: name(s.node), version: nodeOf(s.node)?.version ?? '' })}</p>
              <ProofBlock
                operation={a.op}
                label={a.op === 'retry' ? `Retry ${name(s.node)}` : `Continue without ${name(s.node)}`}
                begin={() => ({ node: a.node })}
                run={(p) => act(a.op, a.node, p)}
              />
              <button onclick={() => (asking = null)} data-testid="update-ask-back">Back</button>
            </div>
          {/if}
        </li>
      {/each}
    </ol>

    {#if done}<p class="notice ok small" role="status" data-testid="update-done">{done}</p>{/if}
    {#if canCancel && can('admin')}
      <button disabled={busy} onclick={cancel} data-testid="update-cancel">{busy ? 'Working…' : 'Cancel update'}</button>
      <p class="muted small">{say('progress_cancel')}</p>
    {/if}
    {#if error}<p class="notice bad small" role="alert" data-testid="update-error">{problemText(error)}</p>{/if}
  {/if}
</section>

<style>
  .steps {
    display: grid;
    gap: var(--space-2);
    padding-left: var(--space-4);
  }
  .acts {
    display: flex;
    gap: var(--space-2);
    flex-wrap: wrap;
    margin-top: var(--space-1);
  }
  .ask {
    margin-top: var(--space-2);
    padding: var(--space-2);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
  }
  .bar {
    height: 6px;
    background: var(--surface-2);
    border-radius: var(--radius-full);
    overflow: hidden;
    margin: var(--space-1) 0;
    max-width: 320px;
  }
  .fill {
    height: 100%;
    background: var(--accent);
  }
</style>
