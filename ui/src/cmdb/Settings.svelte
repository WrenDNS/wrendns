<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: DSC-918, DSC-920 (T31.11c) - the settings page. Its one action comes first: start the pull
  // without the import of the node's CMDB, or forget that choice (`POST /api/v1/node-import/skip`,
  // the same as `wrendns-cmdb skip-node-import [--undo]`; Operator). Below it, what the companion
  // runs with: each value is set where the companion starts (environment or flag) and is shown
  // with that name; it changes at the next start.
  import { ApiError, postJson, type Status } from './api';
  import HelpButton from './HelpButton.svelte';

  let { status, onchange }: { status: Status; onchange: () => void } = $props();
  const s = $derived(status.settings);
  const canChange = $derived(status.you.role === 'operator' || status.you.role === 'admin');
  const skipped = $derived(status.node_import.skipped_ms !== null);
  const imported = $derived(status.node_import.last_ms !== null);
  let busy = $state(false);
  let message = $state('');
  let failed = $state(false);

  async function skip(undo: boolean) {
    busy = true;
    message = '';
    failed = false;
    try {
      await postJson('/api/v1/node-import/skip', { undo });
      message = undo
        ? 'The choice is forgotten: a companion that has not imported the node’s CMDB yet imports it before it pulls.'
        : 'Recorded: the companion pulls without importing the node’s CMDB first (a waiting companion starts within 5 seconds).';
      onchange();
    } catch (e) {
      failed = true;
      message = e instanceof ApiError ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  const httpsText: Record<string, string> = {
    tls: 'its own certificate (HTTPS only)',
    behind_tls_proxy: 'plain HTTP behind a TLS proxy',
    none: 'plain HTTP: the sign-in is off',
  };
  const h = $derived(status.https);

  const tokenText: Record<string, string> = {
    set: 'set',
    none: 'not set',
    missing: 'file not there yet',
    unreadable: 'file cannot be read',
  };
  // REQ: DSC-920 (fix/cmdb-pull-with-paired-token) - the kind of credential, never the token.
  const credentialText: Record<string, string> = {
    paired: 'the companion’s own paired token',
    token_file: 'the token file (unpaired)',
    none: 'none: the pull is off',
  };
</script>

<section class="page" data-testid="cmdb-settings">
  <div class="title-row">
    <h1>Settings</h1>
    <HelpButton id="cmdb-companion-settings" />
  </div>

  <div class="card">
    <div class="title-row">
      <h2>Import of the node's CMDB</h2>
      <HelpButton id="cmdb-companion-node-import" />
    </div>
    <div class="actions">
      {#if skipped}
        <button type="button" onclick={() => skip(true)} disabled={busy || !canChange} data-testid="cmdb-skip-undo">Forget the skip</button>
      {:else}
        <button type="button" onclick={() => skip(false)} disabled={busy || !canChange || imported} data-testid="cmdb-skip">
          Pull without importing the node's CMDB
        </button>
      {/if}
      {#if !canChange}<span class="muted">This needs the operator role.</span>{/if}
      {#if imported && !skipped}<span class="muted">The node's CMDB is already imported.</span>{/if}
    </div>
    {#if message}
      <p class={failed ? 'notice bad' : 'notice ok'} role={failed ? 'alert' : 'status'} data-testid="cmdb-skip-result">{message}</p>
    {/if}
  </div>

  <div class="card">
    <div class="title-row">
      <h2>The credential for the pull</h2>
      <HelpButton id="cmdb-companion-node-token" />
    </div>
    {#if s.paired}<p class="muted" data-testid="cmdb-paired-credential">Paired: the pull and the import use the companion’s own token from the pairing. The token file is not needed.</p>{/if}
    <dl class="kv">
      <dt>The pull uses</dt><dd data-testid="cmdb-pull-credential">{credentialText[s.pull_credential] ?? s.pull_credential}</dd>
      <dt>Token file (unpaired only)</dt><dd data-testid="cmdb-token-state">{tokenText[s.node_token] ?? s.node_token}</dd>
      <dt>File <code>WRENDNS_CMDB_NODE_TOKEN_FILE</code></dt><dd><code>{s.node_token_file ?? '-'}</code></dd>
    </dl>
    {#if s.node_token_problem}<p class="notice warn" role="status" data-testid="cmdb-token-problem">{s.node_token_problem}</p>{/if}
    {#if s.node_token_file_open}<p class="notice warn" role="status">Other users can read the token file: make it mode 0400, owned by the companion’s user.</p>{/if}
  </div>

  <div class="card" data-testid="cmdb-https">
    <div class="title-row">
      <h2>HTTPS</h2>
      <HelpButton id="cmdb-companion-https" />
    </div>
    <dl class="kv">
      <dt>Served as</dt><dd data-testid="cmdb-https-mode">{httpsText[h.mode] ?? h.mode}</dd>
      <dt>Certificate <code>WRENDNS_CMDB_TLS_CERT</code></dt><dd><code>{s.tls_cert ?? '-'}</code></dd>
      <dt>Key <code>WRENDNS_CMDB_TLS_KEY</code></dt><dd><code>{s.tls_key ?? '-'}</code></dd>
      {#if h.certificate}
        <dt>Valid until</dt><dd data-testid="cmdb-https-not-after">{new Date(h.certificate.not_after).toLocaleString()} ({h.certificate.days_left} days)</dd>
      {/if}
      <dt>Trusted proxies <code>WRENDNS_CMDB_TRUSTED_PROXIES</code></dt><dd><code>{s.trusted_proxies.length ? s.trusted_proxies.join(', ') : '-'}</code></dd>
    </dl>
    {#if !h.signin}
      <p class="notice warn" role="status" data-testid="cmdb-https-off">
        The sign-in through WrenDNS is off: it works only over HTTPS. Set <code>WRENDNS_CMDB_TLS_CERT</code> and <code>WRENDNS_CMDB_TLS_KEY</code>, or <code>WRENDNS_CMDB_BEHIND_TLS_PROXY=1</code> with the proxy's address, and restart the companion.
      </p>
    {/if}
    {#if h.certificate?.expired}
      <p class="notice bad" role="alert">The certificate has ended: renew it. The companion re-reads the files within 30 seconds.</p>
    {:else if h.certificate?.expiring_soon}
      <p class="notice warn" role="status" data-testid="cmdb-https-expiring">The certificate ends in {h.certificate.days_left} days: renew it. The companion re-reads the files within 30 seconds.</p>
    {/if}
  </div>

  <div class="card">
    <h2>What the companion runs with</h2>
    <p class="muted">Set where the companion starts (its environment or flags); a change takes effect at its next start.</p>
    <dl class="kv" data-testid="cmdb-settings-list">
      <dt>Listener <code>WRENDNS_CMDB_LISTEN</code></dt><dd><code>{s.listen}</code></dd>
      <dt>Node <code>WRENDNS_CMDB_NODE_URL</code></dt><dd><code>{s.node_url ?? 'none'}</code></dd>
      <dt>Records kept as <code>WRENDNS_CMDB_PEER</code></dt><dd><code>{s.peer || '-'}</code></dd>
      <dt>Node CA file <code>WRENDNS_CMDB_NODE_CA</code></dt><dd>{s.node_ca ? 'set' : 'not set'}</dd>
      <dt>Data directory <code>WRENDNS_CMDB_DATA_DIR</code></dt><dd><code>{s.data_dir}</code></dd>
      <dt>Disk cap <code>WRENDNS_CMDB_MAX_DISK_MIB</code></dt><dd>{s.max_disk_mib} MiB</dd>
      <dt>Skip the import <code>WRENDNS_CMDB_SKIP_NODE_IMPORT</code></dt><dd>{s.skip_node_import ? 'yes' : 'no'}</dd>
      <dt>Pull</dt><dd data-testid="cmdb-pull-state">{s.pull ? 'on' : 'off'}</dd>
    </dl>
  </div>
</section>
