<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: DSC-918, DSC-920 (T31.11c) - the status page: `GET /api/v1/status` as a person reads it.
  // The action comes first; the store's longer counts fold away.
  import { bytes, when, type Status } from './api';
  import HelpButton from './HelpButton.svelte';

  let { status, onrefresh, busy }: { status: Status; onrefresh: () => void; busy: boolean } = $props();
  const ni = $derived(status.node_import);
  const s = $derived(status.settings);
</script>

<section class="page" data-testid="cmdb-status">
  <div class="title-row">
    <h1>Status</h1>
    <HelpButton id="cmdb-companion-status" />
  </div>
  <div class="actions">
    <button type="button" onclick={onrefresh} disabled={busy} data-testid="cmdb-refresh">Refresh</button>
    <span class="muted">Signed in as {status.you.name} ({status.you.role})</span>
  </div>

  <div class="card">
    <h2>Configuration items</h2>
    <dl class="kv">
      <dt>Configuration items</dt><dd data-testid="cmdb-cis">{status.cis}</dd>
      <dt>Source records</dt><dd data-testid="cmdb-records">{status.source_records}</dd>
      <dt>Records not linked to an item</dt><dd>{status.unlinked_records}</dd>
      <dt>Review queue</dt>
      <dd data-testid="cmdb-review-open">
        <a href="#/review">{status.review_open} open</a>
        {#if status.review_overflow > 0}
          <span class="badge warn" data-testid="cmdb-review-overflow">{status.review_overflow} dropped (queue full)</span>
        {/if}
      </dd>
      <dt>Quarantine</dt>
      <dd data-testid="cmdb-quarantine-open">
        <a href="#/quarantine">{status.quarantine_open} open</a>
        {#if status.quarantine_overflow > 0}
          <span class="badge bad" data-testid="cmdb-quarantine-overflow">{status.quarantine_overflow} dropped (queue full)</span>
        {/if}
      </dd>
      <dt>Conflicts</dt>
      <dd data-testid="cmdb-conflicts-open">
        <a href="#/conflicts">{status.conflicts_open} open</a>{#if status.conflicts_muted > 0} <span class="muted">({status.conflicts_muted} muted)</span>{/if}
      </dd>
      <dt>Changes (MACD)</dt>
      <dd data-testid="cmdb-macd-status">
        <a href="#/changes">{status.macd_open} open</a>
        <span class="muted">({status.macd_requested} requested, {status.macd_approved} approved)</span>
        {#if status.macd_in_learning}
          <span class="badge warn">Learning until {when(status.macd_learning_until_ms)}</span>
        {/if}
        {#if status.macd_detected_overflow > 0}
          <span class="badge bad">{status.macd_detected_overflow} overflow</span>
        {/if}
      </dd>
      <dt>Pending agent plans</dt>
      <dd data-testid="cmdb-plans-pending">
        <a href="#/changes">{status.plans_pending} pending</a>
      </dd>
      <dt>Silent sources (&gt; 24 h)</dt><dd data-testid="cmdb-silent-sources">{status.silent_sources}</dd>
      <dt>Precedence rules</dt><dd data-testid="cmdb-precedence-rules">{status.precedence_rules}</dd>
    </dl>
  </div>

  <div class="card" data-testid="cmdb-api-mcp-card">
    <div class="title-row">
      <h2>API &amp; MCP</h2>
      <HelpButton id="cmdb-companion-api-mcp" />
    </div>
    <dl class="kv">
      <dt>OpenAPI 3.1</dt>
      <dd><a href="/api/v1/openapi.json" target="_blank" rel="noopener"><code>/api/v1/openapi.json</code></a></dd>
      <dt>MCP endpoint</dt>
      <dd><code>POST /mcp</code> <span class="muted">(Streamable HTTP, 15 tools: 8 read, 4 plan-only, request_cmdb_macd, human-only apply_plan, discard_plan)</span></dd>
      <dt>Agent authentication</dt>
      <dd>WrenDNS companion-scoped bearer token (<code>companion:cmdb:&lt;role&gt;</code>)</dd>
    </dl>
    <p class="small muted">Agent writes are plan-only and expire after 10 minutes; a person must apply them on <a href="#/changes">Changes</a>.</p>
  </div>

  <div class="card" data-testid="cmdb-alerts-status">
    <div class="title-row">
      <h2>Alerts to WrenDNS</h2>
      <HelpButton id="cmdb-companion-alert-delivery" />
    </div>
    <dl class="kv">
      <dt>State</dt><dd data-testid="cmdb-alerts-state">{status.alerts.state}</dd>
      <dt>Open alerts</dt><dd data-testid="cmdb-alerts-open">{status.alerts.open}</dd>
      <dt>Primary</dt><dd><code>{status.alerts.primary ?? '-'}</code></dd>
      <dt>Last attempt</dt><dd>{when(status.alerts.last_ms)}</dd>
      <dt>Last accepted</dt><dd>{when(status.alerts.last_ok_ms)}</dd>
      {#if status.alerts.reason}<dt>Reason</dt><dd><code>{status.alerts.reason}</code></dd>{/if}
    </dl>
    {#if status.alerts.error}
      <p class="notice warn" role="status" data-testid="cmdb-alerts-error">{status.alerts.error}</p>
    {/if}
  </div>

  <div class="card" data-testid="cmdb-pull">
    <h2>The pull from WrenDNS</h2>
    {#if status.signin.paired && (status.signin.failing?.length ?? 0) > 0}
      <p class="notice warn" role="status" data-testid="cmdb-signin-failing">
        New sign-ins and agent token checks wait while these WrenDNS nodes fail: <code>{status.signin.failing?.join(', ')}</code>.
      </p>
    {/if}
    {#if !s.node_url && !s.pull && !s.pull_problem}
      <p class="muted">No WrenDNS node is set (<code>WRENDNS_CMDB_NODE_URL</code>): the CMDB takes records through its own API only.</p>
    {:else if !s.pull}
      <p class="notice warn" role="status" data-testid="cmdb-pull-off">
        The pull is off: {s.pull_problem ?? s.node_token_problem ?? (s.paired ? 'the paired node could not be used.' : 'the companion is not paired and has no node token.')}
      </p>
      {#if s.paired && s.pull_problem && s.node_token_problem}
        <p class="notice warn" role="status" data-testid="cmdb-pull-off-token">
          That node address can only be used with the token file: {s.node_token_problem} Or unset <code>WRENDNS_CMDB_NODE_URL</code> to pull from the paired node.
        </p>
      {/if}
    {:else}
      <dl class="kv">
        <dt>Node</dt><dd><code>{s.node_url ?? 'the paired node'}</code></dd>
        <dt>Credential</dt><dd data-testid="cmdb-pull-credential-status">{s.pull_credential === 'paired' ? 'the paired token' : s.pull_credential === 'token_file' ? 'the token file' : 'none'}</dd>
        <dt>Last pull</dt><dd>{when(status.pull.last_ms)}</dd>
        <dt>Last good pull</dt><dd>{when(status.pull.last_ok_ms)}</dd>
        <dt>Snapshots taken</dt><dd>{status.pull.snapshots}</dd>
      </dl>
      {#if status.pull.error}<p class="notice bad" role="alert">{status.pull.error}</p>{/if}
    {/if}
  </div>

  <div class="card" data-testid="cmdb-node-import">
    <div class="title-row">
      <h2>Import of the node's CMDB</h2>
      <HelpButton id="cmdb-companion-node-import" />
    </div>
    {#if ni.waiting}
      <p class="notice warn" role="status" data-testid="cmdb-node-import-waiting">
        The pull waits for the import ({ni.waiting.state}): {ni.waiting.error ?? ni.waiting.reason}
      </p>
    {/if}
    <dl class="kv">
      <dt>Imported</dt><dd data-testid="cmdb-node-import-last">{when(ni.last_ms)}</dd>
      <dt>Skipped</dt><dd data-testid="cmdb-node-import-skipped">{ni.skipped_ms ? when(ni.skipped_ms) : 'no'}</dd>
    </dl>
  </div>

  <details class="card">
    <summary>The store</summary>
    <dl class="kv">
      <dt>Disk used</dt><dd>{bytes(status.used_bytes)} of {status.max_disk_mib} MiB</dd>
      <dt>Crosswalk rows</dt><dd>{status.crosswalk_rows}</dd>
      <dt>Aliases</dt><dd>{status.aliases}</dd>
      <dt>Window rows</dt><dd>{status.window_rows}</dd>
      <dt>Runs</dt><dd>{status.runs}</dd>
      <dt>Bodies</dt><dd>{status.bodies}</dd>
      <dt>Outbound rows over the cap</dt><dd>{status.outbound_capped}</dd>
    </dl>
  </details>
</section>
