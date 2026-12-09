<script lang="ts">
  // REQ: API-016, OBS-010, OBS-006 (T23.11, ADR-903 §7, ADR-984) — Settings → Telemetry: where this
  // cluster sends query events (event sinks) and metrics (the OTLP export). Operators see them
  // read-only; only an admin adds, changes or removes one (the server enforces it). A sink or the
  // export changed here applies on every node within seconds, with no restart; one the
  // configuration files define is read-only ("set by file"); a token or header value is entered
  // through SecretField (write-only, stored by name). A copy of a sink stored through the API that a
  // sink of the same name in the files hides (ADR-1129) is listed as hidden, not running; an admin
  // can remove that copy (the file's sink stays and keeps running).
  import { api, type S } from '../api';
  import { can } from '../session.svelte';
  import { poll } from '../poll';
  import ConfigEditor, { type Field } from './ConfigEditor.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';
  import OtlpExport from './OtlpExport.svelte';
  import { secretNameFor } from './SecretField.svelte';
  import { ensureUiData, patchFields, uiData } from '../ui-data.svelte';
  $effect(() => { ensureUiData(); });

  const isAdmin = $derived(can('admin'));
  let list = $state<S['SinkList'] | null>(null);
  let error = $state<unknown>(null);

  async function load() {
    try {
      list = await api.sinks();
      error = null;
      if (!removing) removeError = null;
    } catch (e) {
      error = e;
    }
  }
  $effect(() => poll(load, 10_000));
  // A change reaches this node's sinks within a second or so: read the status again then.
  const reloadSoon = () => {
    setTimeout(() => void load(), 1_500);
  };

  // REQ: API-016, API-014 (ADR-1129) - the stored copy a file's sink hides: asked about first, then deleted.
  // The confirmation shows what the server's dry run says (a delete forwarded from a replica is judged
  // by the primary, whose files can differ from this node's), not a fixed text.
  let confirming = $state<string | null>(null);
  let removing = $state(false);
  let removeError = $state<unknown>(null);
  let removeImpact = $state<{ impact?: string; warnings: string[] } | null>(null);
  async function askRemove(name: string) {
    removing = true;
    removeError = null;
    removeImpact = null;
    try {
      const d = await api.deleteEntry('sinks', name, true);
      removeImpact = { impact: d.impact, warnings: d.warnings ?? [] };
      confirming = name;
    } catch (e) {
      removeError = e;
      await load();
    } finally {
      removing = false;
    }
  }
  function cancelRemove() {
    confirming = null;
    removeImpact = null;
    removeError = null;
  }
  async function removeHidden(name: string) {
    removing = true;
    removeError = null;
    try {
      await api.deleteEntry('sinks', name);
      confirming = null;
      removeImpact = null;
      await load();
      reloadSoon();
    } catch (e) {
      removeError = e;
      confirming = null;
      removeImpact = null;
      await load();
    } finally {
      removing = false;
    }
  }

  const type = (v: Record<string, unknown>) => v.type as string | undefined;
  const WEBHOOK_KEYS = new Set(['url', 'token_ref', 'token_scheme', 'batch', 'flush_secs', 'spill_max_bytes']);
  const SYSLOG_KEYS = new Set(['address', 'facility']);
  const FILE_KEYS = new Set(['path', 'max_bytes', 'keep']);
  // REQ: OBS-905 (T55.1, ADR-1139 point 7) — a SIEM format (cef, leef, ecs) goes on syslog, file and
  // webhook sinks; the webhook also takes the batch formats. The format list follows the kind.
  const SIEM_FORMATS = ['json_lines', 'cef', 'leef', 'ecs'];
  const ALL_FORMATS = ['json_lines', 'json_array', 'otlp_logs', 'cef', 'leef', 'ecs'];
  const sinkFields = $derived<Field[]>(
    patchFields(
      uiData.pageFields.sink,
      {
        token_ref: { secretName: (n) => secretNameFor('sink', n, 'token') },
        format: {
          showIf: (v) => ['webhook', 'syslog', 'file'].includes(String(type(v))),
          optionsWhen: (v) => (type(v) === 'webhook' ? ALL_FORMATS : SIEM_FORMATS),
        },
      },
      (f) =>
        WEBHOOK_KEYS.has(f.key)
          ? { showIf: (v) => type(v) === 'webhook' }
          : SYSLOG_KEYS.has(f.key)
            ? { showIf: (v) => type(v) === 'syslog' }
            : FILE_KEYS.has(f.key)
              ? { showIf: (v) => type(v) === 'file' }
              : undefined,
    ),
  );

  function summary(def: Record<string, unknown>): string {
    const t = String(def.type ?? '');
    const where = t === 'file' ? String(def.path ?? '') : t === 'syslog' ? String(def.address ?? '') : String(def.url ?? '');
    return `${t}: ${where}${def.token_ref ? ' · token stored' : ''}`;
  }

</script>

<section class="card" data-testid="telemetry-tab">
  <h2>Where events and metrics go<HelpButton id="sinks" /></h2>
  <p class="muted">
    Copy every query event to your own log pipeline (an event sink), and push the metrics to an OpenTelemetry collector. A change applies on every node within
    seconds, with no restart, and a slow or missing destination never slows DNS.
  </p>
  {#if !isAdmin}
    <p class="notice" role="status" data-testid="telemetry-readonly">Only an admin changes these. You can see what each node sends.</p>
  {/if}
  <ErrorNote {error} />
  <ErrorNote error={removeError} />
  {#if list && list.items.length}
    <ul class="status small" data-testid="sink-status">
      {#each list.items as s (s.hiddenByFile ? `${s.name}#hidden` : s.name)}
        <li data-testid="sink-state" data-sink={s.name} data-hidden={s.hiddenByFile ? 'true' : undefined}>
          <strong>{s.name}</strong>
          {#if s.hiddenByFile}<span class="badge warn" data-testid="sink-hidden-badge">hidden by the configuration file</span>{/if}
          {#if s.running}<span class="badge ok">running on this node</span>{:else}<span class="badge bad">not running on this node</span>{/if}
          {#if s.reason}<span class="bad-text">{s.reason}</span>{/if}
          {#if s.hiddenByFile && isAdmin}
            {#if confirming === s.name}
              <span class="small" role="status" data-testid="sink-hidden-confirm-text">
                Remove the copy stored through the API?
                {removeImpact?.impact ?? 'The sink defined in the configuration file stays and keeps running.'}
                {#each removeImpact?.warnings ?? [] as w (w)}<span class="warn-text" data-testid="sink-hidden-warning"> {w}</span>{/each}
              </span>
              <button class="link small danger" disabled={removing} data-testid="sink-hidden-confirm" onclick={() => removeHidden(s.name)}>Remove the stored copy</button>
              <button class="link small" disabled={removing} data-testid="sink-hidden-cancel" onclick={cancelRemove}>Cancel</button>
            {:else}
              <button class="link small danger" disabled={removing} data-testid="sink-hidden-remove" aria-label={`Remove the stored copy of ${s.name}`} onclick={() => askRemove(s.name)}>Remove</button>
            {/if}
          {/if}
          {#if s.tokenSource === 'stored'}
            <span class="muted">token <span class="mono">{s.token}</span></span>
            {#if s.tokenReadable === false}<span class="badge bad" data-testid="sink-token-issue">can't be read on this node</span>{/if}
          {:else if s.tokenSource === 'file'}
            <span class="muted">token from a file</span>
          {/if}
          {#if s.dropped > 0}<span class="badge warn" data-testid="sink-dropped">{s.dropped} dropped since start</span>{/if}
        </li>
      {/each}
    </ul>
  {/if}
</section>

<ConfigEditor
  kind="sink"
  path="sinks"
  role="admin"
  title="Event sinks"
  noun="sink"
  help="sinks"
  fields={sinkFields}
  {summary}
  fileReadOnly
  onchanged={() => {
    void load();
    reloadSoon();
  }}
/>

<OtlpExport />

<style>
  .status {
    list-style: none;
    padding: 0;
    margin: 0.5rem 0 0;
    display: grid;
    gap: 0.35rem;
  }
  .status li {
    display: flex;
    gap: 0.5rem;
    flex-wrap: wrap;
    align-items: center;
  }
  .bad-text {
    color: var(--bad);
  }
  .warn-text {
    color: var(--warn-strong, var(--warn));
  }
</style>
