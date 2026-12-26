<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: DSC-918, DSC-920 (T31.11c) - the settings page. Its one action comes first: start the pull
  // without the import of the node's CMDB, or forget that choice (`POST /api/v1/node-import/skip`,
  // the same as `wrendns-cmdb skip-node-import [--undo]`; Operator). Below it, what the companion
  // runs with: each value is set where the companion starts (environment or flag) and is shown
  // with that name; it changes at the next start.
  import {
    ApiError,
    getJson,
    newIdemKey,
    postJson,
    putJson,
    type CatalogAttr,
    type CatalogResponse,
    type PrecedenceResponse,
    type PrecedenceRule,
    type Status,
  } from './api';
  import HelpButton from './HelpButton.svelte';

  let { status, onchange }: { status: Status; onchange: () => void } = $props();
  const s = $derived(status.settings);
  const canChange = $derived(status.you.role === 'operator' || status.you.role === 'admin');
  const isAdmin = $derived(status.you.role === 'admin');
  const skipped = $derived(status.node_import.skipped_ms !== null);
  const imported = $derived(status.node_import.last_ms !== null);
  let busy = $state(false);
  let message = $state('');
  let failed = $state(false);

  let linkStrength = $state('0.5');
  let reviewStrength = $state('0.2');
  let reviewCap = $state('2000');
  let windowMinutes = $state('60');
  let matchDirty = $state(false);
  let matchBusy = $state(false);
  let matchMsg = $state('');
  let matchFailed = $state(false);

  let disappearAfterDays = $state('14');
  let detectSettleSecs = $state('600');
  let unconfirmedAlertHours = $state('24');
  let planExpiryDays = $state('30');
  let historyDays = $state('90');
  let macdRetentionDays = $state('365');
  let requireSecondApprover = $state(false);
  let macdDirty = $state(false);
  let macdBusy = $state(false);
  let macdMsg = $state('');
  let macdFailed = $state(false);

  interface DraftRule {
    ci_type: string;
    attribute: string;
    scope: string;
    sourcesText: string;
    silent: 'next' | 'hold';
    hold_days: number;
  }

  let catalog = $state<CatalogAttr[]>([]);
  let precCap = $state(256);
  let precRules = $state<DraftRule[]>([]);
  let precBusy = $state(false);
  let precMsg = $state('');
  let precFailed = $state(false);

  function editableAttrsFor(ciType: string): CatalogAttr[] {
    return catalog.filter((a) => a.ci_type === ciType && a.cardinality === 'single' && !a.manual_only);
  }

  async function loadPrecedence() {
    try {
      const [cat, prec] = await Promise.all([
        getJson<CatalogResponse>('/api/v1/catalog'),
        getJson<PrecedenceResponse>('/api/v1/precedence'),
      ]);
      catalog = cat.attributes;
      precCap = prec.cap;
      precRules = prec.rules.map((r) => ({
        ci_type: r.ci_type,
        attribute: r.attribute,
        scope: r.scope,
        sourcesText: r.sources.join(', '),
        silent: r.silent,
        hold_days: r.hold_days,
      }));
    } catch (e) {
      precFailed = true;
      precMsg = e instanceof ApiError ? e.message : String(e);
    }
  }

  $effect(() => {
    void status.precedence_rules;
    loadPrecedence();
  });

  function addRule() {
    const first = catalog.find((a) => a.ci_type === 'device' && a.cardinality === 'single' && !a.manual_only);
    precRules = [
      ...precRules,
      {
        ci_type: first?.ci_type ?? 'device',
        attribute: first?.name ?? 'name',
        scope: '',
        sourcesText: (first?.default_precedence ?? ['manual', 'unifi']).slice(0, 3).join(', '),
        silent: 'next',
        hold_days: 7,
      },
    ];
  }

  function removeRule(idx: number) {
    precRules = precRules.filter((_, i) => i !== idx);
  }

  function moveRule(idx: number, delta: -1 | 1) {
    const target = idx + delta;
    if (target < 0 || target >= precRules.length) return;
    const copy = [...precRules];
    const tmp = copy[idx];
    copy[idx] = copy[target];
    copy[target] = tmp;
    precRules = copy;
  }

  async function savePrecedence(ev: SubmitEvent) {
    ev.preventDefault();
    precBusy = true;
    precMsg = '';
    precFailed = false;
    const payload: PrecedenceRule[] = precRules.map((r, position) => ({
      position,
      ci_type: r.ci_type,
      attribute: r.attribute,
      scope: r.scope.trim(),
      sources: r.sourcesText
        .split(',')
        .map((x) => x.trim())
        .filter(Boolean),
      silent: r.silent,
      hold_days: Number(r.hold_days) || 7,
    }));
    try {
      await putJson('/api/v1/precedence', { rules: payload, reason: 'updated in Settings UI' }, newIdemKey());
      precMsg = `Saved ${payload.length} precedence rule(s).`;
      await loadPrecedence();
      onchange();
    } catch (e) {
      precFailed = true;
      precMsg = e instanceof ApiError ? e.message : String(e);
    } finally {
      precBusy = false;
    }
  }

  $effect(() => {
    const m = status.matching;
    if (!matchDirty && m) {
      linkStrength = String(m.link_strength);
      reviewStrength = String(m.review_strength);
      reviewCap = String(m.review_cap);
      windowMinutes = String(m.window_minutes);
    }
  });

  $effect(() => {
    const ms = status.macd_settings;
    if (!macdDirty && ms) {
      disappearAfterDays = String(ms.disappear_after_days);
      detectSettleSecs = String(ms.detect_settle_secs);
      unconfirmedAlertHours = String(ms.unconfirmed_alert_hours);
      planExpiryDays = String(ms.plan_expiry_days);
      historyDays = String(ms.history_days);
      macdRetentionDays = String(ms.macd_retention_days);
      requireSecondApprover = ms.require_second_approver;
    }
  });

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

  async function saveMatching(ev: SubmitEvent) {
    ev.preventDefault();
    matchBusy = true;
    matchMsg = '';
    matchFailed = false;
    try {
      await putJson('/api/v1/settings', {
        link_strength: Number(linkStrength),
        review_strength: Number(reviewStrength),
        review_cap: Number(reviewCap),
        window_minutes: Number(windowMinutes),
      });
      matchDirty = false;
      matchMsg = 'Saved. New matching thresholds apply to subsequent observations and rebuilds.';
      onchange();
    } catch (e) {
      matchFailed = true;
      matchMsg = e instanceof ApiError ? `${e.message}${e.hint ? ` (${e.hint})` : ''}` : String(e);
    } finally {
      matchBusy = false;
    }
  }

  async function saveMacd(ev: SubmitEvent) {
    ev.preventDefault();
    macdBusy = true;
    macdMsg = '';
    macdFailed = false;
    try {
      await putJson(
        '/api/v1/macd/settings',
        {
          disappear_after_days: Number(disappearAfterDays),
          detect_settle_secs: Number(detectSettleSecs),
          unconfirmed_alert_hours: Number(unconfirmedAlertHours),
          plan_expiry_days: Number(planExpiryDays),
          history_days: Number(historyDays),
          macd_retention_days: Number(macdRetentionDays),
          require_second_approver: requireSecondApprover,
        },
        newIdemKey(),
      );
      macdDirty = false;
      macdMsg = 'Saved MACD and history settings.';
      onchange();
    } catch (e) {
      macdFailed = true;
      macdMsg = e instanceof ApiError ? `${e.message}${e.hint ? ` (${e.hint})` : ''}` : String(e);
    } finally {
      macdBusy = false;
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

  <div class="card" data-testid="cmdb-matching-settings">
    <div class="title-row">
      <h2>Matching &amp; queue thresholds</h2>
      <HelpButton id="cmdb-companion-matching-settings" />
    </div>
    <form onsubmit={saveMatching}>
      <div class="filters">
        <div class="field">
          <label for="cmdb-link-strength">Auto-link MAC strength (0.3–0.9)</label>
          <input
            id="cmdb-link-strength"
            type="number"
            step="0.05"
            min="0.3"
            max="0.9"
            bind:value={linkStrength}
            oninput={() => (matchDirty = true)}
            disabled={!isAdmin || matchBusy}
            data-testid="cmdb-setting-link-strength"
          />
        </div>
        <div class="field">
          <label for="cmdb-review-strength">Review MAC strength (0.05–&lt;link)</label>
          <input
            id="cmdb-review-strength"
            type="number"
            step="0.05"
            min="0.05"
            max="0.89"
            bind:value={reviewStrength}
            oninput={() => (matchDirty = true)}
            disabled={!isAdmin || matchBusy}
            data-testid="cmdb-setting-review-strength"
          />
        </div>
        <div class="field">
          <label for="cmdb-review-cap">Review queue cap (200–20000)</label>
          <input
            id="cmdb-review-cap"
            type="number"
            step="50"
            min="200"
            max="20000"
            bind:value={reviewCap}
            oninput={() => (matchDirty = true)}
            disabled={!isAdmin || matchBusy}
            data-testid="cmdb-setting-review-cap"
          />
        </div>
        <div class="field">
          <label for="cmdb-window-minutes">Co-occurrence window (min, 15–1440)</label>
          <input
            id="cmdb-window-minutes"
            type="number"
            step="5"
            min="15"
            max="1440"
            bind:value={windowMinutes}
            oninput={() => (matchDirty = true)}
            disabled={!isAdmin || matchBusy}
            data-testid="cmdb-setting-window-minutes"
          />
        </div>
      </div>
      <div class="actions">
        <button type="submit" disabled={!isAdmin || matchBusy} data-testid="cmdb-setting-save">
          Save thresholds
        </button>
        {#if !isAdmin}
          <span class="muted">This needs the admin role.</span>
        {/if}
      </div>
    </form>
    {#if matchMsg}
      <p class={matchFailed ? 'notice bad' : 'notice ok'} role={matchFailed ? 'alert' : 'status'} data-testid="cmdb-setting-result">{matchMsg}</p>
    {/if}
  </div>

  <div class="card" data-testid="cmdb-macd-settings">
    <div class="title-row">
      <h2>MACD &amp; history settings</h2>
      <HelpButton id="cmdb-companion-macd-settings" />
    </div>
    <form onsubmit={saveMacd}>
      <div class="filters">
        <div class="field">
          <label for="cmdb-disappear-days">Disappear after (days, 1–365)</label>
          <input
            id="cmdb-disappear-days"
            type="number"
            min="1"
            max="365"
            bind:value={disappearAfterDays}
            oninput={() => (macdDirty = true)}
            disabled={!isAdmin || macdBusy}
            data-testid="cmdb-macd-disappear-days"
          />
        </div>
        <div class="field">
          <label for="cmdb-detect-settle">Detection settle window (s, 0–86,400)</label>
          <input
            id="cmdb-detect-settle"
            type="number"
            min="0"
            max="86400"
            bind:value={detectSettleSecs}
            oninput={() => (macdDirty = true)}
            disabled={!isAdmin || macdBusy}
            data-testid="cmdb-macd-detect-settle"
          />
        </div>
        <div class="field">
          <label for="cmdb-unconfirmed-hours">Unconfirmed alert delay (h, 1–720)</label>
          <input
            id="cmdb-unconfirmed-hours"
            type="number"
            min="1"
            max="720"
            bind:value={unconfirmedAlertHours}
            oninput={() => (macdDirty = true)}
            disabled={!isAdmin || macdBusy}
            data-testid="cmdb-macd-unconfirmed-hours"
          />
        </div>
        <div class="field">
          <label for="cmdb-plan-expiry">Planned change expiry (days, 1–365)</label>
          <input
            id="cmdb-plan-expiry"
            type="number"
            min="1"
            max="365"
            bind:value={planExpiryDays}
            oninput={() => (macdDirty = true)}
            disabled={!isAdmin || macdBusy}
            data-testid="cmdb-macd-plan-expiry"
          />
        </div>
        <div class="field">
          <label for="cmdb-history-days">Value history retention (days, 1–3,650)</label>
          <input
            id="cmdb-history-days"
            type="number"
            min="1"
            max="3650"
            bind:value={historyDays}
            oninput={() => (macdDirty = true)}
            disabled={!isAdmin || macdBusy}
            data-testid="cmdb-macd-history-days"
          />
        </div>
        <div class="field">
          <label for="cmdb-macd-retention">Closed MACD retention (days, 1–3,650)</label>
          <input
            id="cmdb-macd-retention"
            type="number"
            min="1"
            max="3650"
            bind:value={macdRetentionDays}
            oninput={() => (macdDirty = true)}
            disabled={!isAdmin || macdBusy}
            data-testid="cmdb-macd-retention-days"
          />
        </div>
      </div>
      <div class="field check" style="margin-bottom: var(--space-2);">
        <input
          id="cmdb-second-approver"
          type="checkbox"
          bind:checked={requireSecondApprover}
          onchange={() => (macdDirty = true)}
          disabled={!isAdmin || macdBusy}
          data-testid="cmdb-macd-second-approver"
        />
        <label for="cmdb-second-approver">Require a different person to approve planned changes</label>
      </div>
      <div class="actions">
        <button type="submit" disabled={!isAdmin || macdBusy} data-testid="cmdb-macd-settings-save">
          Save MACD settings
        </button>
        {#if !isAdmin}
          <span class="muted">This needs the admin role.</span>
        {/if}
      </div>
    </form>
    {#if macdMsg}
      <p class={macdFailed ? 'notice bad' : 'notice ok'} role={macdFailed ? 'alert' : 'status'} data-testid="cmdb-macd-settings-result">{macdMsg}</p>
    {/if}
  </div>

  <div class="card" data-testid="cmdb-precedence-settings">
    <div class="title-row">
      <h2>Definitive source precedence</h2>
      <HelpButton id="cmdb-companion-precedence" />
    </div>
    <p class="muted small">Order per CI type and attribute (cap {precCap} rules). Scoped rules (<code>group:&lt;id&gt;</code>, <code>network:&lt;id&gt;</code>, <code>location:&lt;slug&gt;</code>) beat type rules, which beat the built-in defaults. <code>wren_app</code> is never allowed.</p>
    <form onsubmit={savePrecedence}>
      {#if !precRules.length}
        <p class="muted">No custom precedence rules configured (built-in catalog defaults apply).</p>
      {:else}
        <div class="ci-list" style="margin-bottom: var(--space-3);">
          {#each precRules as rule, idx}
            {@const opts = editableAttrsFor(rule.ci_type)}
            <div class="list-card" data-testid="cmdb-precedence-row">
              <div class="filters">
                <div class="field">
                  <label for={`prec-type-${idx}`}>CI type</label>
                  <select
                    id={`prec-type-${idx}`}
                    bind:value={rule.ci_type}
                    onchange={() => {
                      const next = editableAttrsFor(rule.ci_type)[0];
                      if (next) rule.attribute = next.name;
                    }}
                    disabled={!isAdmin || precBusy}
                    data-testid="cmdb-precedence-type"
                  >
                    <option value="device">device</option>
                    <option value="interface">interface</option>
                    <option value="network">network</option>
                    <option value="node">node</option>
                    <option value="service">service</option>
                    <option value="upstream">upstream</option>
                  </select>
                </div>
                <div class="field">
                  <label for={`prec-attr-${idx}`}>Attribute</label>
                  <select
                    id={`prec-attr-${idx}`}
                    bind:value={rule.attribute}
                    disabled={!isAdmin || precBusy}
                    data-testid="cmdb-precedence-attr"
                  >
                    {#each opts as a}<option value={a.name}>{a.name}</option>{/each}
                  </select>
                </div>
                <div class="field">
                  <label for={`prec-scope-${idx}`}>Scope (optional)</label>
                  <input
                    id={`prec-scope-${idx}`}
                    type="text"
                    bind:value={rule.scope}
                    placeholder="location:site-a"
                    disabled={!isAdmin || precBusy}
                    data-testid="cmdb-precedence-scope"
                  />
                </div>
                <div class="field">
                  <label for={`prec-sources-${idx}`}>Sources (comma-separated)</label>
                  <input
                    id={`prec-sources-${idx}`}
                    type="text"
                    bind:value={rule.sourcesText}
                    placeholder="manual, snmp, unifi"
                    disabled={!isAdmin || precBusy}
                    data-testid="cmdb-precedence-sources"
                  />
                </div>
                <div class="field">
                  <label for={`prec-silent-${idx}`}>When silent</label>
                  <select
                    id={`prec-silent-${idx}`}
                    bind:value={rule.silent}
                    disabled={!isAdmin || precBusy}
                    data-testid="cmdb-precedence-silent"
                  >
                    <option value="next">Fallback to next fresh</option>
                    <option value="hold">Hold last value</option>
                  </select>
                </div>
                <div class="field">
                  <label for={`prec-hold-${idx}`}>Hold days (1–365)</label>
                  <input
                    id={`prec-hold-${idx}`}
                    type="number"
                    min="1"
                    max="365"
                    bind:value={rule.hold_days}
                    disabled={!isAdmin || precBusy}
                    data-testid="cmdb-precedence-hold-days"
                  />
                </div>
              </div>
              {#if isAdmin}
                <div class="actions" style="margin-bottom: 0;">
                  <button type="button" class="small" disabled={precBusy || idx === 0} onclick={() => moveRule(idx, -1)}>Move up</button>
                  <button type="button" class="small" disabled={precBusy || idx === precRules.length - 1} onclick={() => moveRule(idx, 1)}>Move down</button>
                  <button type="button" class="small danger" disabled={precBusy} onclick={() => removeRule(idx)}>Remove</button>
                </div>
              {/if}
            </div>
          {/each}
        </div>
      {/if}
      <div class="actions">
        {#if isAdmin}
          <button type="button" disabled={precBusy || precRules.length >= precCap} onclick={addRule} data-testid="cmdb-precedence-add">Add rule</button>
          <button type="submit" class="primary" disabled={precBusy} data-testid="cmdb-precedence-save">Save precedence rules</button>
        {:else}
          <span class="muted">This needs the admin role.</span>
        {/if}
      </div>
    </form>
    {#if precMsg}
      <p class={precFailed ? 'notice bad' : 'notice ok'} role={precFailed ? 'alert' : 'status'} data-testid="cmdb-precedence-result">{precMsg}</p>
    {/if}
    <details style="margin-top: var(--space-3);">
      <summary>Built-in attribute catalog defaults ({catalog.length})</summary>
      <div class="timeline" style="margin-top: var(--space-2);">
        {#each catalog as c}
          <div class="timeline-row">
            <strong>{c.ci_type}.{c.name}</strong>
            <span class="badge">{c.cardinality}</span>
            {#if c.manual_only}<span class="badge">manual only</span>{/if}
            {#if c.admin_only}<span class="badge warn">admin only</span>{/if}
            <span class="muted">{c.default_precedence.join(' → ')}</span>
          </div>
        {/each}
      </div>
    </details>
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
