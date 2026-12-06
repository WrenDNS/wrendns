<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: CLD-901, CLD-902, API-901 (T36.5; spec/14 §4.4, §4.5, §9, §12.2, §13) — Settings → WrenDNS Cloud.
  import { api, type S } from '../api';
  import { can } from '../session.svelte';
  import { ago, dateTime } from '../format';
  import { poll } from '../poll';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  const isAdmin = $derived(can('admin'));
  let status = $state<S['CloudStatus'] | null>(null);
  let error = $state<unknown>(null);
  let notice = $state('');
  let busy = $state(false);

  let lanInput = $state('');
  let allowRemoteAdmin = $state(false);
  let allowRemoteGuarded = $state(false);
  let dirty = $state(false);
  let seeded = false;

  let portalBase = $state('');
  let linkStart = $state<(S['CloudLinkStartResponse'] & { expiresAt: number }) | null>(null);
  let linkPoll = $state<S['CloudLinkPollResponse'] | null>(null);
  let pollTimer: ReturnType<typeof setTimeout> | undefined;
  let pollSeq = 0;

  let confirmAction = $state<'unlink' | 'new-key' | null>(null);

  const TUNNEL: Record<string, [string, string]> = {
    up: ['ok', 'Tunnel up'],
    connecting: ['info', 'Connecting'],
    backoff: ['warn', 'Reconnecting'],
    stopped: ['bad', 'Stopped'],
  };
  const CONFIRM = {
    unlink: ['Unlink cluster', 'Marks cluster unlinking and sends Disconnect; local key stays until confirmed. Local DNS is unaffected.'],
    'new-key': [
      'Replace cloud key',
      'Replaces this node cloud key and deletes its certificate (manual recovery for key_in_use or cloud_node_removed). A primary must link again; a replica needs portal confirmation.',
    ],
  } as const;

  const stopLinkPoll = () => {
    pollSeq += 1;
    clearTimeout(pollTimer);
    pollTimer = undefined;
  };

  async function load() {
    try {
      status = await api.cloudStatus();
      error = null;
    } catch (e) {
      error = e;
    }
  }

  $effect(() => poll(load, 10_000));
  $effect(() => () => stopLinkPoll());
  $effect(() => {
    if (status && (!seeded || !dirty)) {
      lanInput = status.lanNetworks.join(', ');
      allowRemoteAdmin = status.allowRemoteAdmin;
      allowRemoteGuarded = status.allowRemoteGuarded;
      seeded = true;
    }
  });

  const badge = $derived<[string, string]>(
    !status ? ['', 'Loading…'] : !status.linked ? ['', 'Not linked'] : (TUNNEL[status.tunnelUp ? 'up' : status.tunnelState] ?? ['', status.tunnelState]),
  );

  const alerts = $derived.by(() => {
    const out: [string, 'status' | 'alert', string, string][] = [];
    if (notice) out.push(['ok', 'status', 'cloud-notice', notice]);
    const s = status;
    if (!s) return out;
    if (s.nonProductionCloud) out.push(['warn', 'status', 'cloud-nonprod-banner', `Not the production cloud: ${s.portalBase ?? 'custom portal'}.`]);
    if (s.renewOnly) out.push(['warn', 'status', 'cloud-renew-only', 'Tunnel is in renew-only mode for expired certificate renewal.']);
    if (s.pendingDisconnect) out.push(['warn', 'status', 'cloud-pending-disconnect', 'Unlink pending: waiting for broker Disconnect confirmation before deleting cloud key.']);
    if (s.healthReasons.length) out.push(['warn', 'status', 'cloud-health-reasons', `Degraded cloud health (local DNS unaffected): ${s.healthReasons.join(', ')}.`]);
    if (s.lastError) out.push(['bad', 'alert', 'cloud-last-error', s.lastError]);
    return out;
  });

  const statusRows = $derived.by(() => {
    const s = status;
    if (!s) return [];
    const M = 'mono break-all';
    const join = (xs: (string | false | null | undefined)[]) => xs.filter(Boolean).join(' · ');
    return (
      [
        ['State', s.linked ? 'Linked' : 'Not linked', 'cloud-link-state', ''],
        s.linked && !!s.slug && ['Slug', s.suffix ? `${s.slug} (${s.slug}.${s.suffix})` : s.slug, 'cloud-slug', 'mono'],
        s.linked && !!s.tenantId && ['Tenant ID', s.tenantId, 'cloud-tenant', M],
        s.linked && !!s.suffix && ['Suffix', s.suffix, 'cloud-suffix', 'mono'],
        s.linked && !!s.tunnelHost && ['Tunnel host', s.tunnelHost, 'cloud-tunnel-host', M],
        s.linked && !!s.portalBase && ['Portal', s.portalBase, 'cloud-portal', M],
        s.linked && [
          'Tunnel',
          join([s.tunnelState, s.suite, s.roundTripMs != null && `${s.roundTripMs} ms RTT`, s.clockOffsetSecs != null && `clock offset ${s.clockOffsetSecs} s`, s.leaseStatus && `lease ${s.leaseStatus}`]),
          'cloud-tunnel-detail',
          'small',
        ],
        !!s.keyFingerprint && ['Cloud key fingerprint', s.keyFingerprint, 'cloud-fingerprint', M],
        s.certNotAfter != null && [
          'Certificate',
          join([`Expires ${dateTime(s.certNotAfter)} (${ago(s.certNotAfter)})`, s.certNotBefore != null && `issued ${dateTime(s.certNotBefore)}`, s.renewAt != null && `renews ${dateTime(s.renewAt)}`]),
          'cloud-cert',
          'small',
        ],
        ['Effective LAN networks', s.effectiveLanNetworks.join(', ') || 'none', 'cloud-effective-lan', `${M} small`],
        ['Configured LAN networks', s.lanNetworks.join(', ') || 'none', 'cloud-configured-lan', `${M} small`],
        ['Relay opt-ins', `Remote admin: ${s.allowRemoteAdmin ? 'on' : 'off'} · Remote guarded: ${s.allowRemoteGuarded ? 'on' : 'off'}`, 'cloud-relay-policy', 'small'],
      ] as ([string, string, string, string] | false)[]
    ).filter((x): x is [string, string, string, string] => Boolean(x));
  });

  const noteFor = (r?: string | null) =>
    !r
      ? 'pending'
      : r === 'name_applied'
        ? 'applied'
        : /^name_(invalid|reserved|taken)$/.test(r)
          ? `${r}: rename this node`
          : r === 'name_removed'
            ? 'removed in the cloud'
            : r === 'name_unknown'
              ? 'waiting for registration'
              : r === 'removal_held'
                ? `${r}: waiting for portal confirmation`
                : r === 'removal_refused' || r === 'store_unavailable'
                  ? `${r}: retried every 10 min`
                  : r === 'removal_unknown'
                    ? `${r}: not in register`
                    : r;

  const memberRows = $derived.by(() => {
    if (!status) return [];
    const byId = new Map<string, { id: string; state: string; tone: string; name: string }>();
    for (const m of status.members) {
      byId.set(m.nodeId, {
        id: m.nodeId,
        state: m.state,
        tone: m.state === 'confirmed' ? 'ok' : m.state === 'denied' ? 'bad' : 'warn',
        name: '–',
      });
    }
    for (const n of status.nodeNames) {
      const r = byId.get(n.nodeId) ?? { id: n.nodeId, state: '–', tone: '', name: '–' };
      r.name = `${n.name || (n.result ? 'no valid name' : '–')}${n.result ? ` (${noteFor(n.result)})` : ''}`;
      byId.set(n.nodeId, r);
    }
    return [...byId.values()];
  });

  const pollText = $derived.by(() => {
    if (!linkPoll) return '';
    if (linkPoll.status === 'pending') return linkPoll.notice ?? 'Waiting for confirmation in the portal…';
    if (linkPoll.status === 'complete')
      return `Link confirmed${linkPoll.slug && linkPoll.suffix ? ` for ${linkPoll.slug}.${linkPoll.suffix}` : ''}.`;
    const err = linkPoll.error ?? linkPoll.errorCode ?? linkPoll.status;
    return linkPoll.offersNewKey ? `${err} — use Make a new cloud key to recover.` : err;
  });
  const pollFailed = $derived(Boolean(linkPoll && linkPoll.status !== 'pending' && linkPoll.status !== 'complete'));

  async function run(fn: () => Promise<string>, reload = true) {
    busy = true;
    error = null;
    notice = '';
    try {
      notice = await fn();
      if (reload) await load();
    } catch (e) {
      error = e;
    } finally {
      busy = false;
    }
  }

  async function runLinkPoll(id: string, ms: number, seq: number) {
    try {
      const r = await api.cloudLinkPoll(id);
      if (seq !== pollSeq) return;
      linkPoll = r;
      if (r.status === 'complete') {
        stopLinkPoll();
        notice = r.slug && r.suffix ? `Linked to ${r.slug}.${r.suffix}.` : 'Linked to WrenDNS Cloud.';
        await load();
      } else if (r.status === 'pending') {
        pollTimer = setTimeout(() => void runLinkPoll(id, ms, seq), ms);
      } else {
        stopLinkPoll();
      }
    } catch (e) {
      if (seq !== pollSeq) return;
      stopLinkPoll();
      error = e;
    }
  }

  const startLink = () => {
    confirmAction = null;
    stopLinkPoll();
    void run(async () => {
      const pb = portalBase.trim();
      const r = await api.cloudLinkStart(pb ? { portalBase: pb } : {});
      linkStart = { ...r, expiresAt: Math.round(Date.now() / 1000) + r.expiresIn };
      linkPoll = { attemptId: r.attemptId, status: 'pending', notice: 'waiting for confirmation in the portal', offersNewKey: false };
      const seq = ++pollSeq;
      const ms = Math.max(1, r.interval || 5) * 1000;
      pollTimer = setTimeout(() => void runLinkPoll(r.attemptId, ms, seq), ms);
      return '';
    }, false);
  };
  const cancelLink = () => {
    stopLinkPoll();
    linkStart = null;
    linkPoll = null;
  };
  const retry = () => void run(async () => (await api.cloudRetry()).message);
  const move = (moveId: string, decision: 'confirm' | 'decline') =>
    void run(async () => (await api.cloudMoveSlug({ moveId, decision })).message);
  const confirmRun = () => {
    const act = confirmAction;
    if (!act) return;
    void run(async () => {
      const r = act === 'unlink' ? await api.cloudUnlink() : await api.cloudNewKey();
      confirmAction = null;
      return 'fingerprint' in r ? `${r.message} Fingerprint: ${r.fingerprint}` : r.message;
    });
  };
  const saveSettings = (e: SubmitEvent) => {
    e.preventDefault();
    void run(async () => {
      const lanNetworks = lanInput.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
      const r = await api.cloudUpdateSettings({ lanNetworks, allowRemoteAdmin, allowRemoteGuarded });
      if (status) status = { ...status, ...r };
      dirty = false;
      return 'Cloud settings saved.';
    });
  };

  const adminBtns = $derived.by(() => {
    const s = status;
    if (!s) return [];
    const out: [string, string, string, boolean, () => void][] = [
      [s.linked ? 'Link again' : 'Link to WrenDNS Cloud', 'primary', 'cloud-link-btn', busy || linkPoll?.status === 'pending', startLink],
    ];
    if (s.linked && (s.lastError || s.tunnelState === 'stopped' || s.tunnelState === 'backoff' || s.healthReasons.length || s.renewOnly))
      out.push(['Retry now', '', 'cloud-retry-btn', busy, retry]);
    if (s.linked || s.keyFingerprint || linkPoll?.offersNewKey)
      out.push(['Make a new cloud key', 'danger', 'cloud-new-key-btn', busy, () => (confirmAction = 'new-key')]);
    if (s.linked && !s.pendingDisconnect)
      out.push(['Unlink', 'danger', 'cloud-unlink-btn', busy, () => (confirmAction = 'unlink')]);
    return out;
  });
</script>

<section class="card" data-testid="cloud-card">
  <div class="card-head">
    <h2>WrenDNS Cloud<HelpButton id="wrendns-cloud" /></h2>
    <span class="badge {badge[0]}" data-testid="cloud-tunnel-badge">{badge[1]}</span>
  </div>
  <p class="muted small">Optional encrypted remote access through WrenDNS Cloud. Local DNS never depends on the cloud tunnel.</p>

  <ErrorNote {error} />
  {#each alerts as [tone, role, tid, text] (tid)}<div class="notice {tone} my2" {role} data-testid={tid}>{text}</div>{/each}

  {#if status?.pendingMoveSlug}
    {@const m = status.pendingMoveSlug}
    <div class="notice warn my2" role="status" data-testid="cloud-move-slug">
      <div>A tenant admin asks to move slug <strong>{m.slug}</strong> to cluster <strong>{m.targetClusterName}</strong> (<code class="mono">{m.targetClusterId}</code>). Expires {dateTime(m.expiresAt)}.</div>
      {#if isAdmin}
        <div class="row mt2">
          <button type="button" class="danger" disabled={busy} onclick={() => move(m.moveId, 'confirm')} data-testid="cloud-move-confirm">Confirm move</button>
          <button type="button" disabled={busy} onclick={() => move(m.moveId, 'decline')} data-testid="cloud-move-decline">Decline</button>
        </div>
      {/if}
    </div>
  {/if}

  {#if status}
    <div class="table-wrap my2">
      <table class="compact" data-testid="cloud-status-table">
        <tbody>{#each statusRows as [k, v, tid, cls] (k)}<tr><th>{k}</th><td class={cls} data-testid={tid}>{v}</td></tr>{/each}</tbody>
      </table>
    </div>

    {#if memberRows.length}
      <h3 class="mt2">Cluster members</h3>
      <div class="table-wrap my2">
        <table class="compact" data-testid="cloud-members">
          <thead><tr><th>Node ID</th><th>State</th><th>Node name</th></tr></thead>
          <tbody>
            {#each memberRows as r (r.id)}<tr><td class="mono">{r.id}</td><td><span class="badge {r.tone}">{r.state}</span></td><td class="small mono">{r.name}</td></tr>{/each}
          </tbody>
        </table>
      </div>
    {/if}

    {#if status.removals.length}
      <h3 class="mt2">Member removals</h3>
      <div class="table-wrap my2">
        <table class="compact" data-testid="cloud-removals">
          <thead><tr><th>Node ID</th><th>Latest answer</th></tr></thead>
          <tbody>
            {#each status.removals as rem (rem.nodeId)}<tr><td class="mono">{rem.nodeId}</td><td class="small">{noteFor(rem.latestAnswer)}</td></tr>{/each}
          </tbody>
        </table>
      </div>
    {/if}

    {#if isAdmin}
      <div class="row my3" data-testid="cloud-admin-actions">
        {#each adminBtns as [lbl, cls, tid, dis, fn] (tid)}<button type="button" class={cls} disabled={dis} onclick={fn} data-testid={tid}>{lbl}</button>{/each}
      </div>

      <details class="my2">
        <summary class="small muted">Advanced: custom portal URL</summary>
        <div class="field-stack">
          <label class="field">Portal base URL (HTTPS host ending in /)
            <input type="text" inputmode="url" placeholder="https://dns.wrendns.com/link/v1/" bind:value={portalBase} data-testid="cloud-portal-input" />
          </label>
        </div>
      </details>

      {#if linkStart}
        {@const uri = linkStart.verificationUriComplete.startsWith('https://') ? linkStart.verificationUriComplete : linkStart.verificationUri.startsWith('https://') ? linkStart.verificationUri : '#'}
        <div class="notice my2" role="status" data-testid="cloud-link-flow">
          <div><strong>Confirm in portal:</strong> <code class="mono" data-testid="cloud-link-code">{linkStart.userCode}</code> · <a href={uri} target="_blank" rel="noreferrer" data-testid="cloud-link-uri">{linkStart.verificationUri}</a></div>
          <div class="small muted">Expires {dateTime(linkStart.expiresAt)} ({linkStart.expiresIn} s) · Key: <code class="mono break-all">{linkStart.fingerprint}</code></div>
          {#each linkStart.members as m (m.nodeId)}<div class="small mono break-all">{m.nodeId} ({m.name || 'no valid name'}): {m.fingerprint ?? 'no key'}</div>{/each}
          <div class="small mt2" class:bad-text={pollFailed} data-testid="cloud-link-poll-status">{pollText}</div>
          <div class="row mt2"><button type="button" onclick={cancelLink} data-testid="cloud-link-cancel">{linkPoll?.status === 'pending' ? 'Cancel' : 'Dismiss'}</button></div>
        </div>
      {/if}

      {#if confirmAction}
        <div class="notice warn my2" role="alert" data-testid="cloud-{confirmAction}-confirm-box">
          <div>{CONFIRM[confirmAction][1]}</div>
          <div class="row mt2">
            <button type="button" class="danger" disabled={busy} onclick={confirmRun} data-testid="cloud-{confirmAction}-confirm">{CONFIRM[confirmAction][0]}</button>
            <button type="button" disabled={busy} onclick={() => (confirmAction = null)} data-testid="cloud-{confirmAction}-cancel">Cancel</button>
          </div>
        </div>
      {/if}

      <form class="stack my3" onsubmit={saveSettings} data-testid="cloud-settings-form">
        <h3>Cloud access settings</h3>
        <label class="field">Additional LAN networks refused over relay (comma-separated CIDRs; IPv4 /8–/32, IPv6 /32–/128)
          <input type="text" bind:value={lanInput} oninput={() => (dirty = true)} placeholder="192.0.2.0/24, 2001:db8:1::/48" data-testid="cloud-lan-input" />
        </label>
        <label class="switch small"><input type="checkbox" role="switch" bind:checked={allowRemoteAdmin} onchange={() => (dirty = true)} data-testid="cloud-remote-admin" />Allow non-guarded admin routes over relay (node-local)</label>
        <label class="switch small"><input type="checkbox" role="switch" bind:checked={allowRemoteGuarded} onchange={() => (dirty = true)} data-testid="cloud-remote-guarded" />Allow guarded actions over relay (node-local)</label>
        <div><button type="submit" class="primary" disabled={busy || !dirty} data-testid="cloud-settings-save">Save cloud settings</button></div>
      </form>
    {:else}
      <p class="muted small my2" data-testid="cloud-readonly">Only a LAN admin can manage WrenDNS Cloud.</p>
    {/if}
  {/if}
</section>
