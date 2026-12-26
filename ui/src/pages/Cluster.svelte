<script lang="ts">
  // REQ: CLU-008 — is the cluster active, healthy, and serving? Every node with its link,
  // configuration version and lag, and DNS serving numbers; pass/fail checks with fixes; and a
  // timeline of joins, disconnects, published and applied versions. Refreshes every 5 s.
  import { api, type S } from '../lib/api';
  import { can, session } from '../lib/session.svelte';
  import { poll } from '../lib/poll';
  import { duration, ms, num, pct, rate, logTime, logDate, clock } from '../lib/format';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import HelpButton from '../lib/components/HelpButton.svelte';
  import HostCard from '../lib/components/HostCard.svelte';
  import Icon from '../lib/components/Icon.svelte';
  import SecretField from '../lib/components/SecretField.svelte';
  import Topology, { type Node } from '../lib/components/Topology.svelte';
  import MaintenanceForm from '../lib/components/MaintenanceForm.svelte';
  import DrillForm from '../lib/components/DrillForm.svelte';
  import NodeRemoveForm from '../lib/components/NodeRemoveForm.svelte';
  import DhcpImpactPanel from '../lib/components/DhcpImpactPanel.svelte';
  import DrillPanel from '../lib/components/DrillPanel.svelte';
  // REQ: CLU-014 (T27.11) — the scheduled drills' schedule and nodes, above the drills.
  import DrillSchedule from '../lib/components/DrillSchedule.svelte';
  import RolloutPanel from '../lib/components/RolloutPanel.svelte';
  import Tabs, { activeTab, type TabItem } from '../lib/components/Tabs.svelte';
  import TabPanel from '../lib/components/TabPanel.svelte';
  import NodeCompare, { COMPARE_WINDOWS } from '../lib/components/NodeCompare.svelte';
  import { refreshHealth } from '../lib/health.svelte';
  import { tick } from 'svelte';
  // REQ: API-910, API-901 (T43.7; ADR-1124 point 20) — the banner and the Update column; the dialog and
  // its views are a lazy chunk (`UpdateHost` in App) opened from here.
  import UpdateBanner from '../lib/components/UpdateBanner.svelte';
  import CopyBox from '../lib/components/CopyBox.svelte';
  import GuardedChange from '../lib/components/GuardedChange.svelte';
  import { activeRollout, howFor, nodeWord, openUpdate, refreshUpdates, stepTone, stepWord, updateReturn, updates } from '../lib/updates.svelte';

  let view = $state<S['ClusterView'] | null>(null);
  let info = $state<S['SystemInfo'] | null>(null);
  let dhcpCluster = $state<S['DhcpClusterResponse'] | null>(null);
  let stmtNode = $state('');
  let stmtText = $state('');
  let error = $state<unknown>(null);

  let nowS = $state(Math.floor(Date.now() / 1000));
  async function load() {
    nowS = Math.floor(Date.now() / 1000);
    void refreshUpdates();
    try {
      const [v, dc] = await Promise.all([api.cluster(), api.dhcpCluster().catch(() => null)]);
      view = v;
      dhcpCluster = dc;
      if (dc?.record?.set?.length && !dc.record.set.includes(stmtNode)) stmtNode = dc.record.set[0] ?? '';
      // A standalone node's own maintenance window comes from its system information.
      if (!view.enabled) info = await api.info();
      error = null;
    } catch (e) {
      error = e;
    }
  }
  const dhcpOn = $derived(!!dhcpCluster?.enabled && !!dhcpCluster?.clustered);
  const dhcpCols = $derived(dhcpOn ? 9 : 8);
  const dhcpNode = (id: string) => dhcpCluster?.nodes?.find((x) => x.nodeId === id) ?? null;
  $effect(() => poll(load, 5000));
  // REQ: API-910 (design 8.1, D5) — the return from the identity provider after "Sign in again to
  // update" lands here with the outcome, which the main bundle already took out of the address
  // (`takeUpdateReturn`): the chunk's return page shows it (and asks for the code).
  $effect(() => {
    if (updateReturn.value) openUpdate('return');
  });
  const urollout = $derived(activeRollout(updates.overview));

  // REQ: OBS-028 (ADR-128) — the node comparison, read on every tab so its tab can say when a
  // node is odd (ADR-121); the window is remembered in this browser.
  let compareWin = $state(rememberedWindow());
  let compare = $state<S['NodeCompare'] | null>(null);
  let compareError = $state<unknown>(null);
  function rememberedWindow(): string {
    try {
      const w = localStorage.getItem('cluster.compare') ?? '';
      return COMPARE_WINDOWS.some((x) => x.id === w) ? w : '24h';
    } catch {
      return '24h';
    }
  }
  function setCompareWin(id: string) {
    compareWin = id;
    try {
      localStorage.setItem('cluster.compare', id);
    } catch {
      // Private windows and blocked storage: the choice just isn't remembered.
    }
  }
  async function loadCompare() {
    const from = COMPARE_WINDOWS.find((w) => w.id === compareWin)?.from ?? '-24h';
    try {
      compare = await api.compare({ from });
      compareError = null;
    } catch (e) {
      compareError = e;
    }
  }
  $effect(() => {
    void compareWin;
    return poll(loadCompare, 60_000);
  });
  const oddNodes = $derived(new Set((compare?.findings ?? []).filter((f) => f.level === 'odd').map((f) => f.nodeId)).size);

  // REQ: OPS-010 (ADR-118) — maintenance per node: a form, an end button, the result's note.
  let maintFor = $state<string | null>(null);
  let maintBusy = $state(false);
  let maintError = $state<unknown>(null);
  let maintNote = $state<string | null>(null);
  const apiNode = (n: Node) => (n.thisNode ? 'local' : n.nodeId);
  // The primary hands over only under automatic failover with another eligible node online.
  const canHandover = (n: Node) =>
    !!view?.failover?.active &&
    (view?.nodes.some((o) => o.nodeId !== n.nodeId && o.eligible && !o.witness && o.up && !o.maintenance) ?? false);
  async function changed(note?: string | null) {
    maintFor = null;
    maintNote = note ?? null;
    await load();
    void refreshHealth();
    window.dispatchEvent(new Event('wrendns:maintenance-changed'));
  }
  async function endMaintenance(node: string) {
    maintBusy = true;
    maintError = null;
    try {
      const r = await api.endMaintenance(node);
      await changed(r.note);
    } catch (e) {
      maintError = e;
    } finally {
      maintBusy = false;
    }
  }
  // REQ: CLU-001 (ADR-155) — an admin removes a node from the cluster (never this node or the
  // primary): the confirmation form in its row, then the result's notes above the page.
  let removeFor = $state<string | null>(null);
  let removeNote = $state<S['NodeRemoval'] | null>(null);
  const canRemove = (n: Node) => can('admin') && !n.thisNode && !n.role.includes('primary');
  async function removed(r: S['NodeRemoval']) {
    removeFor = null;
    removeNote = r;
    await load();
  }
  // REQ: CLU-014 (ADR-151) — a failover drill per node: the form, and the tab with reports. A
  // drilled node is in maintenance with the drill's reason.
  let drillFor = $state<string | null>(null);
  let drillNote = $state<string | null>(null);
  const isDrill = (m: S['NodeMaintenance'] | null | undefined) => !!m && m.reason.startsWith('failover drill');
  const drilling = $derived(view?.nodes.some((n) => isDrill(n.maintenance)) ?? false);
  const drillParam = $derived(new URLSearchParams(location.hash.split('?')[1] ?? '').get('drill'));
  async function drillStarted(r: S['DrillStart']) {
    drillFor = null;
    drillNote = `${r.preview} The report follows about a minute after it ends, under Drills.`;
    await load();
    void refreshHealth();
  }
  // This node's own window (standalone too).
  const mine = $derived(view?.enabled ? view.nodes.find((n) => n.thisNode)?.maintenance : info?.maintenance);
  const until = (m: S['NodeMaintenance']) => `${logDate(m.until)} ${logTime(m.until)}`;

  const kinds: Record<string, string> = {
    joined: 'Joined',
    connected: 'Connected',
    disconnected: 'Disconnected',
    published: 'Published',
    applied: 'Applied',
    sync_failed: 'Sync failed',
    rejected: 'Rejected',
    restarted: 'Restarted',
    fallback_named: 'Fallback named',
    expired: 'Pod gone',
    left: 'Left',
    voted: 'Voted',
    cert_issued: 'Certificate',
    ca_rotation: 'CA rotation',
    maintenance: 'Maintenance',
    maintenance_ended: 'Back in service',
    handover: 'Maintenance handover',
    handover_failed: 'Handover failed',
    lease_lost: 'Lease lapsed',
    lease_renewed: 'Lease renewed',
    lease_released: 'Lease released',
    stepped_down: 'Stepped down',
    rollout_started: 'Rollout',
    rollout_promoted: 'Promoted',
    rollout_failed: 'Rollout failed',
    pinned: 'Pinned',
    unpinned: 'Unpinned',
  };
  const kindClass = (k: string) =>
    k === 'disconnected' || k === 'sync_failed' || k === 'rejected' || k === 'handover_failed' || k === 'lease_lost' || k === 'rollout_failed'
      ? 'bad'
      : k === 'restarted' || k === 'maintenance' || k === 'handover' || k === 'rollout_started' || k === 'pinned'
        ? 'warn'
        : k === 'published' || k === 'applied' || k === 'lease_renewed' || k === 'rollout_promoted'
          ? 'ok'
          : '';
  // REQ: CLU-013 — the nodes running the version baking.
  const canaries = $derived(view?.rollout?.stage === 'canary' ? (view.rollout.canaries ?? []) : []);
  // REQ: CLU-009 (T6.14) — pod churn: joins, pods gone, and restarts in the last hour.
  const churn = $derived.by(() => {
    const since = Date.now() - 3600_000;
    const recent = (view?.events ?? []).filter((e) => Date.parse(e.at) >= since);
    const count = (k: string) => recent.filter((e) => e.kind === k).length;
    // Pods gone: left on shutdown (T6.14), or expired after dying without a word.
    return { joined: count('joined'), expired: count('expired') + count('left'), restarted: count('restarted') };
  });
  // T6.14 — selecting a node in the topology jumps to its row (opening its pod site).
  let selected = $state<string | null>(null);
  async function select(n: Node) {
    if (n.ephemeral && !openSites.includes(n.site)) openSites = [...openSites, n.site];
    selected = n.nodeId;
    await tick();
    // Reduced motion: jump instead of scrolling (T33.6).
    const behavior = matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth';
    document.getElementById(`node-${n.nodeId}`)?.scrollIntoView({ behavior, block: 'center' });
  }
  const avg = (xs: (number | null | undefined)[]) => {
    const v = xs.filter((x): x is number => x != null);
    return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null;
  };
  const shortId = (id: string) => id.slice(0, 8);
  const failing = $derived(view?.checks.filter((c) => !c.ok) ?? []);
  const me = $derived(view?.nodes.find((n) => n.thisNode));
  const siteOf = (id: string) => view?.nodes.find((n) => n.nodeId === id)?.site ?? id;
  // REQ: CLU-009 — Kubernetes resolver pods come and go: shown per site, collapsed.
  const fixed = $derived(view?.nodes.filter((n) => !n.ephemeral) ?? []);
  const podSites = $derived.by(() => {
    const by = new Map<string, NonNullable<typeof view>['nodes']>();
    for (const n of view?.nodes ?? []) if (n.ephemeral) by.set(n.site, [...(by.get(n.site) ?? []), n]);
    return [...by.entries()];
  });
  let openSites = $state<string[]>([]);
  const toggleSite = (s: string) =>
    (openSites = openSites.includes(s) ? openSites.filter((x) => x !== s) : [...openSites, s]);
  const upPrimaries = $derived(view?.nodes.filter((n) => n.role.includes('primary') && n.up && !n.thisNode) ?? []);
  // REQ: CLU-005 (ADR-048) — a Git-managed node may take over from an emergency primary while it runs.
  const takeover = $derived(
    upPrimaries.length > 0 &&
      upPrimaries.every((n) => n.role === 'emergency primary') &&
      view?.authority === 'gitops' &&
      me?.configSource === 'gitops'
  );
  const primaryUp = $derived(upPrimaries.length > 0 && !takeover);

  // REQ: API-005 (ADR-121) — the page in tabs, the summary above them. A tab with something
  // wrong says so: failing checks and conflicts, a pin or a version baking, problem events in
  // the last hour.
  const problemKinds = new Set(['disconnected', 'sync_failed', 'rejected', 'handover_failed', 'lease_lost', 'rollout_failed']);
  const recentProblems = $derived.by(() => {
    const since = Date.now() - 3600_000;
    return (view?.events ?? []).filter((e) => problemKinds.has(e.kind) && Date.parse(e.at) >= since).length;
  });
  const problems = $derived(failing.length + (view?.conflicts.length ?? 0));
  const stage = $derived(view?.rollout?.stage ?? 'none');
  const stageWord: Record<string, string> = { canary: 'baking', waiting: 'waiting', pinned: 'pinned' };
  const tabs = $derived<TabItem[]>([
    { id: 'nodes', label: 'Nodes', count: view?.nodes.length ?? null },
    { id: 'health', label: 'Health', count: problems || null, alert: problems > 0 },
    { id: 'rollouts', label: 'Rollouts', count: stageWord[stage] ?? null, alert: stage === 'pinned' },
    { id: 'events', label: 'Events', count: recentProblems || null, alert: recentProblems > 0 },
    { id: 'compare', label: 'Compare', count: oddNodes ? `${oddNodes} odd` : null, alert: oddNodes > 0 },
    // REQ: CLU-014 — failover drills.
    { id: 'drills', label: 'Drills', count: drilling ? 'running' : null },
  ]);
  const tab = $derived(activeTab(tabs));

  // REQ: CLU-005 — manual failover (ADR-051): only when the primary is gone.
  let confirming = $state(false);
  let emergency = $state(false);
  let promoting = $state(false);
  let promoteError = $state<unknown>(null);
  // REQ: CLU-005 (`spec/12` §5) — promotion is confirmed with the password (and the code).
  let password = $state('');
  let totp = $state('');
  async function promote() {
    promoting = true;
    promoteError = null;
    try {
      view = await api.promoteCluster(emergency, password, totp);
      confirming = false;
      password = '';
      totp = '';
    } catch (e) {
      promoteError = e;
    } finally {
      promoting = false;
    }
  }
</script>

<div class="page pg-cluster">
  <div class="page-head">
    <h1>Cluster<HelpButton id="cluster" /></h1>
    {#if view?.enabled}
      <span class="badge {view.healthy ? 'ok' : 'bad'}" data-testid="cluster-health">
        {view.healthy ? 'Healthy' : `Needs attention (${failing.length})`}
      </span>
    {/if}
  </div>
  <ErrorNote {error} />
  {#if mine}
    <!-- REQ: OPS-010 — the node serving this page is in maintenance. -->
    <div class="notice warn maint-banner" role="status" data-testid="maintenance-banner">
      <strong>This node is in maintenance</strong> until {until(mine)} ({mine.reason}, by {mine.by}): it reports not ready, so
      load balancers send it no new queries, and it keeps answering what still arrives. Its alerts and health conditions are
      paused.<HelpButton id="maintenance" />
      {#if can('operator')}
        <button onclick={() => endMaintenance('local')} disabled={maintBusy} data-testid="maintenance-end-banner">End maintenance</button>
      {/if}
    </div>
  {/if}
  {#if maintNote}<p class="notice small" data-testid="maintenance-note">{maintNote}</p>{/if}
  {#if removeNote}
    <div class="notice small" role="status" data-testid="node-remove-note">
      <strong>{removeNote.site} ({shortId(removeNote.nodeId)}) was removed from the cluster.</strong>
      {#each removeNote.notes as note, i (i)}<div>{note}</div>{/each}
    </div>
  {/if}
  {#if drillNote}<p class="notice small" data-testid="drill-note">{drillNote} <a href="#/cluster?tab=drills">Drills</a></p>{/if}
  <ErrorNote error={maintError} />

  {#if view && !view.enabled}
    <UpdateBanner />
    <!-- REQ: CLU-014 (T27.11) — the schedule is kept on a single node too: it applies once the node is in a cluster. -->
    <DrillSchedule />
    <section class="card" data-testid="cluster-standalone">
      <h2>This node runs on its own</h2>
      <p>
        A cluster keeps several WrenDNS nodes on one configuration: change it in one place, and every node (a Pi, a
        Kubernetes pod, another machine) follows within seconds, keeps answering if the others are down, and shows up here
        with its health.
      </p>
      <pre class="mono small">wrendns cluster init --name home --advertise https://this-node:8443
wrendns cluster token create        # then, on the other node:
wrendns cluster join tt_join_…</pre>
      <p class="muted small">Run these as the user WrenDNS runs as, then restart it. See the help for what's shared and what stays per node.</p>
    </section>
    {#if can('operator') && !mine}
      <!-- REQ: OPS-010 — a standalone node can be put in maintenance too (readiness, banner, alerts). -->
      <section class="card">
        <h2>Maintenance<HelpButton id="maintenance" /></h2>
        {#if maintFor === 'local'}
          <MaintenanceForm node="local" label="this node" onclose={() => (maintFor = null)} ondone={(r) => changed(r.note)} />
        {:else}
          <p class="small muted">Taking this machine down for a while? Maintenance makes it report not ready (so a load balancer moves away) and pauses its alerts, while it keeps answering DNS.</p>
          <button onclick={() => (maintFor = 'local')} data-testid="maintenance-open">Maintenance…</button>
        {/if}
      </section>
    {/if}
    {#if view.host}
      <!-- REQ: CLU-008 (T6.11) — a standalone node still shows its machine. -->
      <section class="machines">
        <h2>This machine<HelpButton id="host-resources" /></h2>
        <div class="host-grid"><HostCard title="This node" host={view.host} /></div>
      </section>
    {/if}
  {:else if view}
    <section class="card summary">
      <dl class="facts">
        <dt>Cluster</dt><dd>{view.name} <span class="muted mono small">{view.clusterId}</span></dd>
        <dt>Nodes</dt><dd>{view.nodes.length} ({view.nodes.filter((n) => n.up).length} up)</dd>
        <dt>Configuration</dt><dd>version {num(view.newestConfigSeq)}</dd>
        <dt>Primary</dt><dd>{view.nodes.find((n) => n.role.includes('primary'))?.site ?? 'none'}</dd>
        <dt>Configuration from</dt>
        <dd>
          {#if view.source}
            <!-- REQ: CLU-003 — the Git repository, the commit in use, and the last check (ADR-049). -->
            <span data-testid="cluster-source">
              Git: <span class="mono small">{view.source.repo}</span> @ {view.source.gitRef}, <span class="mono small">{view.source.path}</span>
            </span>
            {#if view.source.commit}
              <div class="small">
                commit <span class="mono" title={view.source.commit}>{view.source.commit.slice(0, 12)}</span>
                {#if view.source.subject}“{view.source.subject}”{/if}
                <span class="muted">by {view.source.author}{#if view.source.committedAt}, {logDate(view.source.committedAt)}{/if}{#if view.source.signedBy}, signed by {view.source.signedBy}{/if}</span>
              </div>
            {:else}
              <div class="small muted">no commit accepted yet: nothing is published until one is</div>
            {/if}
            {#if view.source.error}
              <div class="notice {view.source.refused ? 'bad' : 'warn'} small" role="alert">
                {view.source.refused ? 'Newest commit refused' : 'Repository check failed'}: {view.source.error}
                <div class="muted">Every node keeps serving the commit above.</div>
              </div>
            {/if}
            <!-- REQ: API-016, CLU-003 (T23.12, ADR-049, ADR-903) — Git credentials & webhook secret. -->
            <div class="git-credentials" data-testid="cluster-git-credentials">
              <div class="small muted">
                Git credentials and webhook secret <HelpButton id="git-credentials" />
              </div>
              <p class="small muted" data-testid="cluster-git-readonly">
                {#if view.authority === 'gitops'}
                  Read-only: configuration comes from Git, so only the stored secrets below can be set here.
                {:else}
                  Read-only: <code>[cluster.git]</code> is set in the configuration file; only stored secrets can be set here.
                {/if}
              </p>
              {#if view.source.credentials}
                <SecretField
                  label="Repository credentials"
                  testid="git-credentials-field"
                  setting="cluster.git.credentials_ref"
                  help="Access token (or user:password) used when polling a private repository."
                  reference={view.source.credentials.source === 'stored' ? view.source.credentials.at : undefined}
                  filePath={view.source.credentials.source === 'file' ? view.source.credentials.at : undefined}
                  fileFromConfig={view.source.credentials.source === 'file'}
                  fileReadable={view.source.credentials.readable}
                  fileReason={view.source.credentials.reason}
                  canSet={can('admin')}
                  onsaved={load}
                />
              {/if}
              {#if view.source.webhookSecret}
                <SecretField
                  label="Webhook secret"
                  testid="git-webhook-secret-field"
                  setting="cluster.git.webhook_secret_ref"
                  help="HMAC secret for POST /api/v1/hooks/git (at least 16 characters)."
                  reference={view.source.webhookSecret.source === 'stored' ? view.source.webhookSecret.at : undefined}
                  filePath={view.source.webhookSecret.source === 'file' ? view.source.webhookSecret.at : undefined}
                  fileFromConfig={view.source.webhookSecret.source === 'file'}
                  fileReadable={view.source.webhookSecret.readable}
                  fileReason={view.source.webhookSecret.reason}
                  canSet={can('admin')}
                  onsaved={load}
                />
              {/if}
              {#if !view.source.credentials && !view.source.webhookSecret}
                <p class="small muted">No repository credentials or webhook secret are configured in <code>[cluster.git]</code>.</p>
              {/if}
            </div>
          {:else}
            {view.authority === 'gitops' ? 'Git (only Git-managed nodes may publish it)' : 'the primary (its file and UI)'}
          {/if}
        </dd>
        <!-- REQ: CLU-005 — how the cluster fails over (ADR-056). -->
        {#if view.failover}
          <dt>Failover<HelpButton id="voter-links" /></dt>
          <dd data-testid="cluster-failover">
            {#if view.failover.active}
              automatic: {view.failover.reachableVoters} of {view.failover.voters} voters reachable
              {#if view.failover.leaseHeld}<span class="muted small">· this primary's lease: {Math.round(view.failover.leaseSecondsLeft ?? 0)} s left</span>{/if}
              <!-- REQ: CLU-005 (T24.38) — a voter this node reaches only some of the time. -->
              {#if view.failover.unstableVoters?.length}
                <div class="notice warn small" role="status" data-testid="cluster-unstable-voters">
                  {#each view.failover.unstableVoters as v (v.nodeId)}
                    <div>
                      {siteOf(v.nodeId)}: its link dropped {v.drops} times in the last {Math.round(v.windowSeconds / 60)} minutes
                      (last {v.lastDropSecondsAgo} s ago). A voter reached only some of the time can lose a vote or a lease renewal.
                    </div>
                  {/each}
                </div>
              {/if}
              {#if view.failover.votedFor}<div class="muted small">voted for {siteOf(view.failover.votedFor)} in epoch {view.failover.votedEpoch}</div>{/if}
            {:else if view.failover.mode === 'auto'}
              automatic, but waiting for 3 or more voters ({view.failover.voters} now)
            {:else}
              manual (promote a node when the primary is gone)
            {/if}
            <!-- REQ: CLU-005 (T24.46, ADR-1130) — the fallback: the replica that stands first if the primary fails. -->
            {#if view.failover.fallback}
              <div class="muted small" data-testid="cluster-fallback">
                fallback: {siteOf(view.failover.fallback)}{#if view.failover.fallbackSince}{' '}since {clock(view.failover.fallbackSince / 1000)}{/if}{#if !view.failover.active} (manual: nobody stands automatically){/if}
                <HelpButton id="cluster-fallback" />
              </div>
            {/if}
          </dd>
        {/if}
      </dl>
      {#if me && me.role === 'replica' && can('admin') && !view.failover?.active}
        <div class="promote">
          {#if !confirming}
            <button onclick={() => (confirming = true)} disabled={primaryUp} title={primaryUp ? 'The primary is up' : ''}
              >{takeover ? 'Take over from the emergency primary…' : 'Promote this node…'}</button
            >
            {#if primaryUp}<span class="muted small">Available when the primary is gone.</span>{/if}
          {:else}
            <div class="notice" role="alertdialog" aria-label="Promote this node">
              {#if takeover}
                <p>
                  <strong>Make {me.site} the primary again?</strong> The emergency primary ({upPrimaries.map((n) => n.site).join(', ')})
                  steps down by itself, and this node publishes from Git again, continuing from version {num(me.configSeq)}.
                </p>
              {:else}
                <p>
                  <strong>Make {me.site} the primary?</strong> Use this only when the primary is gone. This node continues from
                  version {num(me.configSeq)}; if the old primary comes back, it steps down, and anything it changed in the
                  meantime is listed under Conflicts.
                </p>
              {/if}
              {#if view.authority === 'gitops' && me.configSource !== 'gitops'}
                <label class="check"
                  ><input type="checkbox" bind:checked={emergency} /> Emergency: keep the configuration at version {num(me.configSeq)} (this
                  node isn't managed from Git, so it can't publish changes)</label
                >
              {/if}
              {#if dhcpOn}
                <p class="small muted" data-testid="promote-dhcp-note">
                  {dhcpCluster?.serviceImpact?.previews.promote ??
                    'DHCP: promoting this node makes it the active DHCP allocator after the short safety wait (W); if its lease store is not checked, new devices wait up to Wl while existing clients keep renewing.'}
                </p>
              {/if}
              <label class="field"
                >Your password <input type="password" autocomplete="current-password" bind:value={password} /></label
              >
              {#if session.user?.totpEnabled}
                <label class="field"
                  >Code from your authenticator app <input inputmode="numeric" autocomplete="one-time-code" bind:value={totp} /></label
                >
              {/if}
              <ErrorNote error={promoteError} />
              <div class="row">
                <button class="primary" onclick={promote} disabled={promoting || !password}>{promoting ? 'Promoting…' : 'Promote'}</button>
                <button onclick={() => (confirming = false)}>Cancel</button>
              </div>
            </div>
          {/if}
        </div>
      {/if}
    </section>

    <!-- REQ: CLU-013 (ADR-116) — a pin stays loud on every tab; the full banner (what it holds
         back, Unpin) is on Rollouts. -->
    {#if view.rollout?.pinned && tab !== 'rollouts'}
      {@const p = view.rollout.pinned}
      <div class="notice warn" role="status" data-testid="pin-note">
        <strong>The cluster is pinned to version {p.to}</strong> by {p.by}: {p.reason}. Configuration changes wait until it's
        unpinned. <a href="#/cluster?tab=rollouts">Rollouts</a>
      </div>
    {/if}
    <Tabs {tabs} active={tab} label="Cluster" />
    <TabPanel active={tab}>
    {#if tab === 'nodes'}
      <UpdateBanner />
      <!-- REQ: CLU-008 (T6.14) — the cluster at a glance. -->
      <section class="card">
        <h2>Topology<HelpButton id="cluster-topology" /></h2>
        <Topology nodes={view.nodes} onselect={select} {canaries} />
      </section>

      <section class="card">
        <h2>Nodes</h2>
        <div class="table-wrap">
          <table class="nodes">
            <thead>
              <tr>
                <th>Node</th>
                <th>Status</th>
                <th>Configuration</th>
                <!-- REQ: CLU-015 (ADR-903 §6) — each member's stored secrets: its head, what it has applied, and what it can't read. -->
                <th>Secrets<HelpButton id="cluster-secrets" /></th>
                <th>Serving DNS</th>
                {#if dhcpOn}
                  <!-- REQ: CLU-903, API-901 (T51.6) — per-member DHCP role, right, store check, lag, and waits. -->
                  <th>DHCP<HelpButton id="cluster-dhcp" /></th>
                {/if}
                <th>Version</th>
                <!-- REQ: API-910 (T43.7, design 8.4) — each node's update state, the step by hand where it needs one. -->
                <th>Update<HelpButton id="update-rollout" /></th>
                <th>Uptime</th>
              </tr>
            </thead>
            <tbody>
              {#snippet row(n: NonNullable<typeof view>['nodes'][number])}
                <tr data-testid="cluster-node" id={`node-${n.nodeId}`} class:selected={selected === n.nodeId}>
                  <td>
                    <strong>{n.site}</strong>
                    <span class="badge {n.role === 'primary' ? 'ok' : n.role.includes('emergency') ? 'warn' : ''}">{n.witness ? 'witness' : n.role}</span>
                    <!-- REQ: CLU-005 (T24.46, ADR-1130) — the node that holds the fallback role. -->
                    {#if view?.failover?.fallback === n.nodeId}<span class="badge" data-testid="cluster-node-fallback" title="The fallback: this node stands first if the primary fails. The primary chooses it automatically, and the choice can change.">Fallback</span>{/if}
                    {#if n.witness}<span class="muted small" data-testid="cluster-node-witness">witness, votes only</span>{/if}
                    {#if n.ephemeral}<span class="muted small">pod</span>{/if}
                    {#if n.thisNode}<span class="muted small">this node</span>{/if}
                    <div class="mono muted small" title={n.nodeId}>
                      {shortId(n.nodeId)}{#if n.configSource}{' · '}{n.configSource === 'gitops' ? 'Git-managed' : 'local file'}{/if}
                    </div>
                    <!-- REQ: API-902, CLU-001 (T27.19; ADR-1163) — each member's registered guarded-assertion key fingerprint. -->
                    {#if n.assertionKeyFingerprint}
                      <div class="mono muted small" data-testid="cluster-node-assertion-key" title={`Assertion key SHA-256: ${n.assertionKeyFingerprint}`}>
                        key {n.assertionKeyFingerprint.slice(0, 16)}<HelpButton id="cluster-assertion-key" />
                      </div>
                    {/if}
                    <!-- REQ: API-902 (T27.14g0) - the web UI address the node announces (a plain http(s) URL only). -->
                    {#if n.apiUrl && /^https?:\/\//.test(n.apiUrl)}
                      <div class="small" data-testid="cluster-node-api"><a href={n.apiUrl} target="_blank" rel="noopener noreferrer">{n.apiUrl.replace(/^https?:\/\//, '')}</a></div>
                    {/if}
                    <!-- REQ: OBS-010 (T24.5, fork #2) — a replica that hasn't reached its primary for a while (a silent split). -->
                    {#if n.primarySilentSeconds != null}
                      <div class="small" data-testid="cluster-node-primary-silent">
                        <span class="badge warn">no contact with the primary</span> for {duration(n.primarySilentSeconds)}
                        <HelpButton id="primary-unreachable" />
                      </div>
                    {/if}
                    {#if n.pod}<div class="muted small" data-testid="cluster-node-pod">pod <span class="mono">{n.pod}</span>{#if n.kubeNode}{' on '}<span class="mono">{n.kubeNode}</span>{/if}</div>{/if}
                    <!-- REQ: OPS-010 — the window, and the actions for operators. -->
                    {#if n.maintenance}
                      <div class="small" data-testid="cluster-node-maintenance">
                        <span class="badge warn" title={`by ${n.maintenance.by}`}><Icon name="wrench" size={12} /> maintenance</span>
                        {duration(n.maintenance.secondsLeft)} left · {n.maintenance.reason}
                      </div>
                    {/if}
                    {#if (can('operator') && !n.witness) || canRemove(n)}
                      <div class="small">
                        {#if can('operator') && !n.witness}
                          {#if n.maintenance}
                            <button class="link small" onclick={() => endMaintenance(apiNode(n))} disabled={maintBusy} data-testid="maintenance-end">End maintenance</button>
                          {:else if maintFor !== n.nodeId}
                            <button class="link small" onclick={() => (maintFor = n.nodeId)} data-testid="maintenance-open">Maintenance…</button>
                          {/if}
                          {#if !n.maintenance && drillFor !== n.nodeId && (view?.nodes.length ?? 0) > 1}
                            · <button class="link small" onclick={() => (drillFor = n.nodeId)} data-testid="drill-open-form">Drill…</button>
                          {/if}
                        {/if}
                        <!-- REQ: CLU-001 (ADR-155) — an admin removes a stale or retired node. -->
                        {#if canRemove(n) && removeFor !== n.nodeId}
                          {#if can('operator') && !n.witness}·{/if}
                          <button class="link small" onclick={() => (removeFor = n.nodeId)} data-testid="node-remove-open">Remove…</button>
                        {/if}
                      </div>
                    {/if}
                  </td>
                  <td>
                    <span class="badge {n.up ? 'ok' : 'bad'}">{n.up ? 'up' : 'down'}</span>
                    <div class="muted small">
                      {#if n.thisNode}—{:else}<span title={n.link === 'relayed' ? 'No stream to this node (manual failover keeps replicas linked to the primary only): another node reports it up.' : undefined}>{n.link}</span>{#if n.rttMs != null}{' · '}{ms(n.rttMs)} RTT{/if}{#if !n.up}{' · '}seen {duration(n.lastSeenSecondsAgo)} ago{/if}{/if}
                    </div>
                    <!-- REQ: CLU-009 (T24.33) — a witness's vote: the last reply to this node's vote request or lease renewal, and the epoch it voted in. -->
                    {#if n.witness && n.vote}
                      <div class="small" data-testid="cluster-node-vote">
                        {#if n.vote.lastReplySecondsAgo != null}
                          last vote {duration(n.vote.lastReplySecondsAgo)} ago{#if n.vote.lastGrantSecondsAgo != null && n.vote.lastGrantSecondsAgo !== n.vote.lastReplySecondsAgo}, last grant {duration(n.vote.lastGrantSecondsAgo)} ago{/if}{#if n.vote.votedEpoch != null}, epoch {n.vote.votedEpoch}{/if}
                        {:else}
                          <span class="muted">no vote asked of it by this node yet</span>
                        {/if}
                        <HelpButton id="cluster-witness" />
                      </div>
                    {/if}
                  </td>
                  <td>
                    {#if n.witness}
                      <span class="muted" data-testid="cluster-node-config-na">not applicable</span>
                    {:else}
                    version {num(n.configSeq)}
                    {#if canaries.includes(n.nodeId) || (n.thisNode && n.role === 'primary' && canaries.length)}<span class="badge warn" data-testid="cluster-node-canary">canary</span>{/if}
                    {#if n.sourceCommit}<span class="mono muted small" title={n.sourceCommit}> · {n.sourceCommit.slice(0, 7)}</span>{/if}
                    <div class="small {n.configLag ? 'warn-text' : 'muted'}">
                      {#if n.configLag}{n.configLag} behind{#if n.behindSeconds != null}{' '}for {duration(n.behindSeconds)}{/if}{:else}in sync{/if}
                    </div>
                    {/if}
                  </td>
                  <td class="small" data-testid="cluster-node-secrets">
                    {#if n.witness}
                      <span class="muted" data-testid="cluster-node-secrets-na">not applicable</span>
                    {:else if n.secrets}
                      {@const sec = n.secrets}
                      <span class="badge {n.role.includes('primary') || sec.inSync ? 'ok' : sec.applied ? 'warn' : ''}" data-testid="cluster-node-secrets-state">
                        {n.role.includes('primary') ? 'primary' : sec.inSync ? 'in sync' : sec.applied ? 'behind' : 'not reported'}
                      </span>
                      <div class="muted">head {sec.head ?? '–'} · applied {sec.applied ?? '–'}</div>
                      {#if sec.unreadable}<div class="warn-text" data-testid="cluster-node-unreadable">{sec.unreadable} unreadable here</div>{/if}
                      {#if sec.held}<div class="muted" data-testid="cluster-node-held">{sec.held} held by the primary</div>{/if}
                    {:else}
                      <span class="muted">not reported</span>
                    {/if}
                  </td>
                  <td>
                    {#if n.witness}
                      <span class="muted" data-testid="cluster-node-dns-na">not applicable</span>
                    {:else}
                    <span class="badge {n.ready ? 'ok' : 'bad'}">{n.ready ? 'ready' : 'not ready'}</span>
                    <div class="muted small">
                      {rate(n.qps)} q/s{#if n.querySharePercent != null}{` (${pct(n.querySharePercent)} of queries)`}{/if} · {pct(n.servfailPercent)} SERVFAIL · upstream p90 {n.upstreamP90Ms > 0 ? ms(n.upstreamP90Ms) : '–'}
                    </div>
                    {#if n.cacheEntries != null}
                      <div class="muted small">cache: {n.cacheHitPercent != null ? `${pct(n.cacheHitPercent)} hits` : 'no lookups'} · {num(n.cacheEntries)} entries</div>
                    {/if}
                    {/if}
                  </td>
                  {#if dhcpOn}
                    {@const dn = dhcpNode(n.nodeId)}
                    <td class="small" data-testid="cluster-node-dhcp">
                      {#if n.witness}
                        <span class="muted">votes only</span>
                      {:else if dn}
                        <span class="badge {dn.role === 'active' ? 'ok' : dn.role === 'removed' ? 'warn' : ''}">{dn.role.replace('_', ' ')}</span>
                        {#if dn.role === 'active'}
                          <span class="badge {dn.hasContact ? 'ok' : 'warn'}" data-testid="cluster-node-dhcp-contact">{dn.hasContact ? `contact (${dn.contactKind})` : 'no contact'}</span>
                        {/if}
                        {#if dn.hasRight}<span class="badge ok">right</span>{:else if dn.silent}<span class="muted">silent</span>{/if}
                        <div class="muted">
                          <span class={dn.checked ? '' : 'warn-text'}>{dn.checked ? 'checked' : 'unchecked'}</span> · {dn.current ? 'current' : 'behind'}
                        </div>
                        {#if dn.wait}
                          <div class="warn-text">{dn.wait.kind}: {dn.wait.cause} ({duration(dn.wait.endsInSecs)})</div>
                        {/if}
                        {#if dn.replicationLagMs != null && dn.role !== 'active'}
                          <div class="muted">lag {ms(dn.replicationLagMs)}</div>
                        {/if}
                        {#if dn.removalWaitingAck}<div class="warn-text">waiting removal ack</div>{/if}
                        {#if dn.missingCapability}<div class="badge bad">upgrade needed</div>{/if}
                      {:else}
                        <span class="muted">–</span>
                      {/if}
                    </td>
                  {/if}
                  <td class="small">{n.version}</td>
                  <td class="small" data-testid="cluster-node-update">
                    {#if updates.overview?.nodes.find((x) => x.node === n.nodeId)}
                      {@const u = updates.overview.nodes.find((x) => x.node === n.nodeId)!}
                      {@const st = urollout?.steps.find((x) => x.node === n.nodeId)}
                      {#if st}
                        <span class="badge {stepTone(st.state)}" data-testid="cluster-node-update-state" data-state={st.state}>{stepWord(st, u, nowS)}</span>
                      {:else}
                        {@const w = nodeWord(u, updates.overview.available?.version)}
                        <span class="badge {w.tone}" data-testid="cluster-node-update-state">{w.word}</span>
                        {#if w.manual}
                          {@const h = howFor(u)}
                          <details class="how">
                            <summary>How</summary>
                            <p data-testid="cluster-node-update-how">{h.text}</p>
                            <CopyBox cmd={h.cmd} testid="cluster-node-update-cmd" />
                          </details>
                        {/if}
                      {/if}
                    {:else}
                      <span class="muted" title="No update status for this node">–</span>
                    {/if}
                  </td>
                  <td class="small">
                    {duration(n.uptimeSeconds)}
                    {#if n.restarts}<div class="warn-text">{n.restarts} restart{n.restarts === 1 ? '' : 's'}</div>{/if}
                    {#if n.certExpiresAt}<div class="muted">cert until {logDate(n.certExpiresAt)}</div>{/if}
                  </td>
                </tr>
                {#if maintFor === n.nodeId}
                  <tr class="maint-row">
                    <td colspan={dhcpCols}>
                      <MaintenanceForm
                        node={apiNode(n)}
                        label={n.thisNode ? 'this node' : (n.pod ?? n.site)}
                        primary={n.role === 'primary'}
                        canHandover={canHandover(n)}
                        onclose={() => (maintFor = null)}
                        ondone={(r) => changed(r.note)}
                      />
                    </td>
                  </tr>
                {/if}
                {#if removeFor === n.nodeId}
                  <tr class="maint-row">
                    <td colspan={dhcpCols}>
                      <NodeRemoveForm
                        nodeId={n.nodeId}
                        site={n.site}
                        up={n.up}
                        failoverActive={!!view?.failover?.active}
                        dhcpInSet={!!dhcpCluster?.record?.set?.includes(n.nodeId)}
                        dhcpRemovePreview={dhcpCluster?.serviceImpact?.previews.remove ?? ''}
                        onclose={() => (removeFor = null)}
                        ondone={removed}
                      />
                    </td>
                  </tr>
                {/if}
                {#if drillFor === n.nodeId}
                  <tr class="maint-row">
                    <td colspan={dhcpCols}>
                      <DrillForm
                        node={apiNode(n)}
                        label={n.thisNode ? 'this node' : (n.pod ?? n.site)}
                        onclose={() => (drillFor = null)}
                        ondone={drillStarted}
                      />
                    </td>
                  </tr>
                {/if}
              {/snippet}
              {#each fixed as n (n.nodeId)}{@render row(n)}{/each}
              {#each podSites as [site, pods] (site)}
                <tr class="pods" data-testid="cluster-pods">
                  <td colspan={dhcpCols}>
                    <button class="link" onclick={() => toggleSite(site)} aria-expanded={openSites.includes(site)}>
                      <Icon name={openSites.includes(site) ? 'chevron-down' : 'chevron-right'} size={16} /> <strong>{site}</strong>: {pods.length} resolver pod{pods.length === 1 ? '' : 's'}
                    </button>
                    <span class="muted small">
                      {pods.filter((p) => p.up).length} up · {pods.filter((p) => p.ready).length} ready ·
                      {rate(pods.reduce((t, p) => t + p.qps, 0))} q/s · {pods.filter((p) => p.configLag > 0).length} behind
                      {#if avg(pods.map((p) => p.cacheHitPercent)) != null}· cache {pct(avg(pods.map((p) => p.cacheHitPercent)) ?? 0)} hits on average (each pod has its own){/if}
                    </span>
                  </td>
                </tr>
                {#if openSites.includes(site)}{#each pods as n (n.nodeId)}{@render row(n)}{/each}{/if}
              {/each}
            </tbody>
          </table>
        </div>
        {#if view.nodes.length === 1}
          <p class="muted small">No other node has connected yet. On another node: <span class="mono">wrendns cluster join</span> with a token from <span class="mono">wrendns cluster token create</span>.</p>
        {/if}
      </section>

      {#if dhcpOn && dhcpCluster}
        {@const dc = dhcpCluster}
        <!-- REQ: CLU-903, CLU-010, API-901 (T51.6) — DHCP serving record, confirm-by deadlines, and guarded admin actions. -->
        <section class="card" data-testid="cluster-dhcp-record">
          <h2>DHCP serving record<HelpButton id="dhcp-serving-record" /></h2>
          {#if dc.oldNodes?.length}
            <div class="notice bad small" role="alert" data-testid="dhcp-old-nodes">
              Upgrade needed for DHCP replication: {dc.oldNodes.map(siteOf).join(', ')}.
            </div>
          {/if}
          {#if dc.servingRefusedReason}
            <div class="notice warn small" role="status" data-testid="dhcp-serving-refused">
              {dc.servingRefusedReason}
            </div>
          {/if}
          {#if dc.noRight}
            <div class="notice warn small" role="status" data-testid="dhcp-no-right-banner">
              No cluster node currently holds the DHCPv4 serving right: new addresses are held back while contact, store confirmation, or a safety wait completes.
            </div>
          {/if}
          {#if dc.record}
            {@const r = dc.record}
            <dl class="facts small">
              <dt>Version</dt><dd>epoch {r.epoch}, v{r.version} <span class="muted">(writer {siteOf(r.writer)})</span></dd>
              <dt>Active</dt><dd>{siteOf(r.active)}</dd>
              <dt>Serving set</dt><dd>{r.set?.length ? r.set.map(siteOf).join(', ') : 'none'}</dd>
              {#if r.nonserving?.length}<dt>Non-serving</dt><dd>{r.nonserving.map(siteOf).join(', ')}</dd>{/if}
              {#if r.removed?.length}<dt>Removed</dt><dd>{r.removed.map(siteOf).join(', ')}</dd>{/if}
              <dt>Mode</dt><dd>{r.automatic ? 'automatic' : 'manual'} · MCLT {duration(r.mcltSecs)} · lease {duration(r.leaseSecs)}</dd>
              {#if r.pendingRemoval}
                <dt>Pending removal</dt>
                <dd class="warn-text" data-testid="dhcp-pending-removal">
                  {siteOf(r.pendingRemoval.nodeId)} (v{r.pendingRemoval.version}) — waiting for {(r.pendingRemoval.waitingFor ?? []).map(siteOf).join(', ')}
                </dd>
              {/if}
              {#if r.confirmBy?.length}
                <dt>Confirm-by</dt>
                <dd data-testid="dhcp-confirm-by">
                  {#each r.confirmBy as cb (cb.nodeId)}
                    <div>{siteOf(cb.nodeId)}: {duration(cb.endsInSecs)} remaining</div>
                  {/each}
                </dd>
              {/if}
              {#if dc.electAskRtt && dc.electAskRtt.count > 0}
                <dt>Election RTT</dt>
                <dd class="muted">
                  avg {dc.electAskRtt.avgMs ?? 0} ms · max {dc.electAskRtt.maxMs} ms ({dc.electAskRtt.count} asks, {dc.electAskRtt.leaseLapses} lapses)
                </dd>
              {/if}
            </dl>
          {:else}
            <p class="muted small">No DHCP serving record yet.</p>
          {/if}
          {#if dc.serviceImpact}
            <DhcpImpactPanel impact={dc.serviceImpact} testId="dhcp-service-impact" showPreviews={true} />
          {/if}
          {#if can('admin')}
            <div class="dhcp-actions" data-testid="dhcp-cluster-actions">
              {#if dc.record?.set?.length}
                <div class="dhcp-action" data-testid="dhcp-action-remove-statement">
                  <h3>Remove from DHCP by statement<HelpButton id="dhcp-member-remove-statement" /></h3>
                  <div class="row">
                    <label class="small">Member
                      <select bind:value={stmtNode} data-testid="dhcp-stmt-node">
                        {#each dc.record.set as id (id)}<option value={id}>{siteOf(id)} ({shortId(id)})</option>{/each}
                      </select>
                    </label>
                    <label class="small">Statement
                      <input type="text" placeholder="Node is powered off permanently and will not serve again" bind:value={stmtText} data-testid="dhcp-stmt-text" />
                    </label>
                  </div>
                  <GuardedChange
                    id="dhcp-member-remove-statement"
                    label="Remove from DHCP by statement"
                    startLabel="Remove by statement"
                    value={{ node: stmtNode, statement: stmtText.trim() }}
                    disabled={!stmtNode || stmtText.trim().length < 10}
                    onDone={() => { stmtText = ''; void load(); }}
                  />
                </div>
              {/if}
              <div class="dhcp-action" data-testid="dhcp-action-new-record">
                <h3>Start new DHCP serving record<HelpButton id="dhcp-record-new" /></h3>
                <GuardedChange
                  id="dhcp-record-new"
                  label="Start new DHCP serving record"
                  startLabel="Start new serving record"
                  disabled={!!dc.oldNodes?.length}
                  onDone={load}
                />
              </div>
            </div>
          {/if}
        </section>
      {/if}
    {:else if tab === 'health'}
      <section class="card">
        <h2>Checks</h2>
        <ul class="checks">
          {#each view.checks as c (c.id)}
            <li class:fail={!c.ok} data-testid="cluster-check">
              <span class="mark" aria-hidden="true"><Icon name={c.ok ? 'check' : 'x'} size={16} /></span>
              <div>
                <div>{c.summary}</div>
                {#if c.fix}<div class="muted small">{c.fix}</div>{/if}
              </div>
            </li>
          {/each}
        </ul>
      </section>

      {#if view.conflicts.length}
        <section class="card" data-testid="cluster-conflicts">
          <h2>Conflicts</h2>
          <p class="muted small">
            Versions this node published after another node took over as primary. They were never applied anywhere; to keep a
            change, make it again where the configuration comes from now.
          </p>
          <ul class="conflicts">
            {#each view.conflicts as k (k.epoch * 1e9 + k.seq)}
              <li>
                <strong>Version {num(k.seq)}</strong> <span class="muted small">(epoch {k.epoch}, published {logDate(k.publishedAt)} {logTime(k.publishedAt)})</span>
                <div class="small">Changed: <span class="mono">{k.changed.join(', ') || '—'}</span></div>
              </li>
            {/each}
          </ul>
        </section>
      {/if}

      <!-- REQ: CLU-008 (T6.11) — the machines nodes run on (pods only when their site is open). -->
      {@const machines = view.nodes.filter((n) => n.host && (!n.ephemeral || openSites.includes(n.site)))}
      {#if machines.length}
        <section class="machines" data-testid="cluster-machines">
          <h2>Machines<HelpButton id="host-resources" /></h2>
          <div class="host-grid">
            {#each machines as n (n.nodeId)}
              {#if n.host}<div class="host-slot" class:selected={selected === n.nodeId}><HostCard title={n.site} sub={`${n.thisNode ? 'this node' : n.role} · ${n.pod ?? shortId(n.nodeId)}`} host={n.host} /></div>{/if}
            {/each}
          </div>
        </section>
      {/if}
    {:else if tab === 'rollouts'}
      <!-- REQ: CLU-013 — the pin, the version baking, and the kept versions. -->
      <RolloutPanel nodes={view.nodes} onchanged={load} />
    {:else if tab === 'compare'}
      <NodeCompare data={compare} error={compareError} win={compareWin} onwindow={setCompareWin} />
    {:else if tab === 'drills'}
      <DrillSchedule />
      <DrillPanel open={drillParam} />
    {:else}
      <section class="card">
        <h2>Events</h2>
        {#if podSites.length || churn.restarted}
          <p class="muted small" data-testid="cluster-churn">
            Last hour: {churn.joined} joined · {churn.expired} pod{churn.expired === 1 ? '' : 's'} gone · {churn.restarted} restart{churn.restarted === 1 ? '' : 's'}
          </p>
        {/if}
        {#if view.events.length === 0}
          <p class="empty">Nothing yet.</p>
        {:else}
          <ol class="events">
            {#each view.events as e, i (i)}
              <li>
                <span class="mono small muted">{logDate(e.at)} {logTime(e.at)}</span>
                <span class="badge {kindClass(e.kind)}">{kinds[e.kind] ?? e.kind}</span>
                <span class="mono small">{view.nodes.find((n) => n.nodeId === e.nodeId)?.site ?? shortId(e.nodeId)}</span>
                <span class="small">{e.detail}</span>
              </li>
            {/each}
          </ol>
        {/if}
      </section>
    {/if}
    </TabPanel>
  {/if}
</div>
