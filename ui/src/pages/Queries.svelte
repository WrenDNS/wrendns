<script lang="ts">
  // REQ: API-005, OBS-007 — the query log: filters (kept in the URL), newest first, paging by
  // cursor, a stage-timing bar per row, and "Why?" (explain, FLT-013) in a drawer.
  import { api, type S } from '../lib/api';
  import { flockCss } from '../lib/flock';
  import { route, navigate, href } from '../lib/router.svelte';
  import { logDate, logTime, ms, num } from '../lib/format';
  import Drawer from '../lib/components/Drawer.svelte';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import ExplainView from '../lib/components/ExplainView.svelte';
  import StatusBadge from '../lib/components/StatusBadge.svelte';
  import ClientChip from '../lib/components/ClientChip.svelte';
  import HelpButton from '../lib/components/HelpButton.svelte';
  import TuningSettings from '../lib/components/TuningSettings.svelte';
  import QuickRuleForm from '../lib/components/QuickRuleForm.svelte';
  import CacheCard from '../lib/components/CacheCard.svelte';
  import RowMenu from '../lib/components/RowMenu.svelte';
  import BlockedAround from '../lib/components/BlockedAround.svelte';
  import CompareDevices from '../lib/components/CompareDevices.svelte';
  import Toasts from '../lib/components/Toasts.svelte';
  import { showToast } from '../lib/toast.svelte';
  import type { Done } from '../lib/log-actions';
  import { compareHref } from '../lib/compare-actions';
  import { refreshAssistantEntry, startAssistantFrom } from '../lib/assistant-entry.svelte';
  import { can } from '../lib/session.svelte';
  import DomainIcon from '../lib/icons/DomainIcon.svelte';
  import { isRouterKey, routerLabelOf } from '../lib/router-name';
  import Picker, { type PickItem } from '../lib/components/Picker.svelte';
  import { loadWorkloads, workloads } from '../lib/workloads.svelte';
  import { deviceItems as buildDeviceItems, typedClient } from '../lib/devices';
  import { placeShort, placeTitle, whyNotPlaced, whyRowNotPlaced } from '../lib/locate';

  const STATUSES = ['blocked', 'cached', 'refreshed', 'forwarded', 'local', 'stale', 'special', 'refused', 'servfail', 'rate_limited'];
  const RANGES = [
    { v: '-15m', l: '15 min' },
    { v: '-1h', l: '1 h' },
    { v: '-24h', l: '24 h' },
    { v: '-168h', l: '7 days' },
    { v: '', l: 'All' },
  ];
  const PAGE = 100;
  $effect(() => {
    void refreshAssistantEntry();
  });

  // The form mirrors the URL; "Search" writes it, and the URL drives loading.
  let name = $state('');
  // REQ: OBS-003 (ADR-171) — `match` holds the Match select's value: a match, or `!` and a match
  // for "does not ..." (the URL keeps them apart: `match=substring&nameNot=true`).
  let match = $state('substring');
  // REQ: OBS-003 (T24.34, ADR-1013) — the clients: several devices, picked by name; each is an
  // address, a router name (`hostname:<label>`) or a Kubernetes workload. The URL holds them comma-separated.
  let clientSel = $state<string[]>([]);
  let devices = $state<PickItem[]>([]);
  // A client in the URL that no list names (an address, an old router-name link) still shows, by its name.
  const clientItems = $derived([
    ...devices,
    ...workloads.items.map((w) => ({ value: w.name, label: w.name, secondary: 'Kubernetes workload', kind: 'workload' })),
    ...clientSel
      .filter((t) => !devices.some((d) => d.value === t) && !workloads.items.some((w) => w.name === t))
      .map((t) => ({ value: t, label: isRouterKey(t) ? routerLabelOf(t) : t, secondary: isRouterKey(t) ? 'router name' : undefined, kind: 'clients' })),
  ]);
  $effect(() => {
    void loadWorkloads();
    void buildDeviceItems().then((d) => {
      devices = d;
      // A link holds the addresses of a multi-address device one by one; they come back as that one device.
      let sel = clientSel;
      for (const it of d) {
        if (!it.value.includes(',')) continue;
        const parts = it.value.split(',');
        if (parts.every((x) => sel.includes(x))) sel = [...sel.filter((x) => !parts.includes(x)), it.value];
      }
      if (sel.length !== clientSel.length) clientSel = sel;
    });
  });
  let statuses = $state(new Set<string>());
  let qtype = $state('');
  let rcode = $state('');
  let clientNot = $state(false);
  let statusNot = $state(false);
  let qtypeNot = $state(false);
  let rcodeNot = $state(false);
  let from = $state('-24h');
  let minLatency = $state('');
  let group = $state('');
  // REQ: OBS-003 (T26.7, ADR-1122) — the answer address filter: addresses, comma-separated.
  let answerQ = $state('');
  let groups = $state<S['GroupInfo'][]>([]);
  $effect(() => {
    api
      .groups()
      .then((g) => (groups = g.items))
      .catch(() => {});
  });
  const groupColor = (n: string | null | undefined) => flockCss(groups, n);

  // Links into the log (dashboard, clients, the nav) change the URL without remounting.
  $effect(() => {
    const p = route.params;
    name = p.get('name') ?? '';
    match = `${p.get('nameNot') === 'true' ? '!' : ''}${p.get('match') ?? 'substring'}`;
    clientSel = (p.get('client') ?? '').split(',').map((t) => t.trim()).filter(Boolean);
    statuses = new Set((p.get('status') ?? '').split(',').filter(Boolean));
    qtype = p.get('qtype') ?? '';
    rcode = p.get('rcode') ?? '';
    clientNot = p.get('clientNot') === 'true';
    statusNot = p.get('statusNot') === 'true';
    qtypeNot = p.get('qtypeNot') === 'true';
    rcodeNot = p.get('rcodeNot') === 'true';
    from = p.get('from') === 'all' ? '' : (p.get('from') ?? '-24h');
    minLatency = p.get('minLatencyMs') ?? '';
    group = p.get('group') ?? '';
    answerQ = p.get('answer') ?? '';
  });

  // REQ: OBS-902, OBS-003 (T26.12, ADR-1122 section 6) - "Where answers point": the node places each row's
  // destination when the page is read (and each live row, 200 new addresses a second at most). The choice is
  // in the URL like the filters, and a search keeps it.
  const locate = $derived(route.params.get('locate') === 'true');
  function setLocate(on: boolean) {
    const p: Record<string, string | undefined> = {};
    for (const [k, v] of route.params.entries()) p[k] = v;
    p.locate = on ? 'true' : undefined;
    navigate('/queries', p, true);
  }
  // Why the page has no places, or fewer (the API's `locationUnavailable`).
  let unplaced = $state<string | null>(null);

  let rows = $state<S['QueryRow'][]>([]);
  let cursor = $state<string | undefined>();
  let scanned = $state<S['ScanStats'] | null>(null);
  let missing = $state<string[]>([]);
  let loading = $state(false);
  let error = $state<unknown>(null);
  let live = $state(false);
  const unplacedWhy = $derived(locate ? whyNotPlaced(unplaced, live) : null);
  let why = $state<S['QueryRow'] | null>(null);
  let explained = $state<S['Explanation'] | null>(null);
  let whyError = $state<unknown>(null);

  function query(): Record<string, string> {
    const q = route.params;
    const o: Record<string, string> = {};
    for (const k of ['name', 'match', 'nameNot', 'client', 'clientNot', 'status', 'statusNot', 'qtype', 'qtypeNot', 'rcode', 'rcodeNot', 'from', 'minLatencyMs', 'group', 'answer', 'trace', 'locate']) {
      const v = q.get(k);
      if (v) o[k] = v;
    }
    if (!q.has('from')) o.from = '-24h';
    // REQ: OBS-017 — a trace ID names its own time.
    if (o.from === 'all' || o.trace) delete o.from;
    if (o.name === undefined) delete o.match;
    // REQ: OBS-003 — a negation without its filter (an old link) is dropped, not sent: the API refuses it.
    for (const [flag, field] of [['nameNot', 'name'], ['clientNot', 'client'], ['statusNot', 'status'], ['qtypeNot', 'qtype'], ['rcodeNot', 'rcode']]) {
      if (!o[field]) delete o[flag];
    }
    return o;
  }

  // REQ: OBS-008 — only the newest load lands: a page still loading when the search changes, or
  // when Live is switched on, must not put its (older) rows into what's showing now.
  let loadSeq = 0;
  async function load(more = false) {
    const seq = ++loadSeq;
    loading = true;
    try {
      const page = await api.queries({ ...query(), limit: PAGE, cursor: more ? cursor : undefined });
      if (seq !== loadSeq) return;
      rows = more ? [...rows, ...page.items] : page.items;
      // Sticky across "Older": an earlier page's rows are still unplaced.
      unplaced = page.locationUnavailable ?? (more ? unplaced : null);
      cursor = page.nextCursor ?? undefined;
      scanned = page.scanned;
      missing = page.missingNodes ?? [];
      error = null;
    } catch (e) {
      if (seq === loadSeq) error = e;
    } finally {
      if (seq === loadSeq) loading = false;
    }
  }

  // REQ: OBS-008 — Live: the server streams matching queries (SSE); rows are added in
  // batches every 250 ms and the newest MAX_LIVE are kept.
  const MAX_LIVE = 500;
  let skipped = $state(0);
  let liveState = $state<'connecting' | 'open' | 'retrying'>('connecting');

  function streamParams(): string {
    const q = query();
    const p = new URLSearchParams();
    for (const k of ['name', 'match', 'nameNot', 'client', 'clientNot', 'status', 'statusNot', 'qtype', 'qtypeNot', 'minLatencyMs', 'locate']) if (q[k]) p.set(k, q[k]);
    return p.toString();
  }

  // REQ: OBS-907 (T58.4) — the Compare devices view takes the page's place (`view=compare`); the log is not read meanwhile.
  const comparing = $derived(route.params.get('view') === 'compare');
  $effect(() => {
    void route.params.toString();
    if (comparing) {
      loadSeq++; // a load still in flight is stale now
      loading = false;
      return;
    }
    if (!live) {
      void load(false);
      return;
    }
    loadSeq++; // a load still in flight is stale now
    loading = false;
    rows = [];
    cursor = undefined;
    scanned = null;
    skipped = 0;
    error = null;
    unplaced = null; // the stored page's notice does not describe live rows
    liveState = 'connecting';
    const qs = streamParams();
    const es = new EventSource(`/api/v1/queries/stream${qs ? `?${qs}` : ''}`);
    let pending: S['QueryRow'][] = [];
    es.addEventListener('query', (m) => {
      pending.push(JSON.parse((m as MessageEvent).data) as S['QueryRow']);
      // Held while a row menu is open: keep the newest MAX_LIVE and count the rest as skipped.
      if (menu && pending.length > MAX_LIVE) {
        pending.shift();
        skipped++;
      }
    });
    es.addEventListener('dropped', (m) => {
      skipped += (JSON.parse((m as MessageEvent).data) as S['TailDropped']).dropped;
    });
    es.onopen = () => (liveState = 'open');
    es.onerror = () => (liveState = 'retrying');
    const flush = setInterval(() => {
      // A row menu open: hold the new rows so the rows under it stay where they are (T58.2).
      if (pending.length === 0 || menu) return;
      const why = pending.find((r) => r.locationUnavailable)?.locationUnavailable;
      if (why) unplaced = why;
      rows = [...pending.reverse(), ...rows].slice(0, MAX_LIVE);
      pending = [];
    }, 250);
    return () => {
      es.close();
      clearInterval(flush);
    };
  });

  const liveIgnores = $derived(live && (route.params.has('rcode') || route.params.has('from') || route.params.has('group') || route.params.has('answer')));

  function search(e?: SubmitEvent) {
    e?.preventDefault();
    navigate('/queries', {
      name: name.trim() || undefined,
      match: name.trim() && match.replace(/^!/, '') !== 'substring' ? match.replace(/^!/, '') : undefined,
      nameNot: name.trim() && match.startsWith('!') ? 'true' : undefined,
      client: clientSel.length ? clientSel.join(',') : undefined,
      clientNot: clientSel.length && clientNot ? 'true' : undefined,
      status: [...statuses].join(',') || undefined,
      statusNot: statuses.size && statusNot ? 'true' : undefined,
      qtype: qtype.trim().toUpperCase() || undefined,
      qtypeNot: qtype.trim() && qtypeNot ? 'true' : undefined,
      rcode: rcode.trim().toUpperCase() || undefined,
      rcodeNot: rcode.trim() && rcodeNot ? 'true' : undefined,
      from: from === '-24h' ? undefined : from || 'all',
      minLatencyMs: minLatency || undefined,
      group: group || undefined,
      answer: answerQ.split(',').map((t) => t.trim()).filter(Boolean).join(',') || undefined,
      locate: locate ? 'true' : undefined,
    });
  }

  function toggleStatus(s: string) {
    const next = new Set(statuses);
    if (next.has(s)) next.delete(s);
    else next.add(s);
    statuses = next;
    search();
  }

  function clear() {
    name = '';
    match = 'substring';
    clientSel = [];
    statuses = new Set();
    qtype = '';
    rcode = '';
    clientNot = statusNot = qtypeNot = rcodeNot = false;
    from = '-24h';
    minLatency = '';
    group = '';
    answerQ = '';
    search();
  }

  // API-010 — a rename shows at once: live rows are relabelled in place, a search re-runs.
  function renamed(ip: string, name: string) {
    if (live) rows = rows.map((x) => (x.client === ip ? { ...x, clientName: name } : x));
    else void load();
  }

  // REQ: FLT-005, OBS-903 (T58.2) — the ⋯ menu of a row, and what its actions say.
  let menu = $state<{ row: S['QueryRow']; opener: HTMLElement } | null>(null);
  let actionError = $state<unknown>(null);
  // REQ: OBS-907 (T58.4) — every row has a menu: "Blocked around this" and comparing devices only read the log.
  // A device is its picker value: all the addresses of a configured device, comma-separated, else the row's address.
  let around = $state<{ row: S['QueryRow']; device: string; opener: HTMLElement } | null>(null);
  // The focus goes back to the row's button (found again by its key when new rows moved it) when the drawer closes.
  function closeAround() {
    const o = around?.opener;
    around = null;
    queueMicrotask(() => {
      const key = o?.dataset.rowkey;
      const el = o?.isConnected ? o : key ? document.querySelector<HTMLElement>(`[data-rowkey="${CSS.escape(key)}"]`) : null;
      el?.focus();
    });
  }
  const deviceOf = (r: S['QueryRow']) => devices.find((d) => d.value.split(',').includes(r.client))?.value ?? r.client;
  function done(d: Done, viaKeyboard: boolean, opener: HTMLElement) {
    actionError = null;
    showToast(d, { focus: viaKeyboard, back: opener });
  }

  async function explain(r: S['QueryRow']) {
    why = r;
    explained = null;
    whyError = null;
    try {
      explained = await api.explain({ name: r.name, client: r.client, qtype: r.qtype });
    } catch (e) {
      whyError = e;
    }
  }

  // REQ: OBS-003, OBS-902 (T26.7, ADR-1122 section 2) — whether this node keeps the address each answer
  // pointed at (false: the log is off, `record_answers` is off or the privacy level is above 0), and the
  // one-time notice to an admin (the server sends `answersNotice` to an admin's own session only).
  let recordAnswers = $state(true);
  let answersNotice = $state(false);
  function readInfo(notice: boolean) {
    api
      .info()
      .then((i) => {
        recordAnswers = i.recordAnswers ?? true;
        if (notice) answersNotice = i.answersNotice === true;
        // The notice says rows now keep the address: not once the switch is off.
        if (!recordAnswers) answersNotice = false;
      })
      .catch(() => {});
  }
  $effect(() => readInfo(true));
  // The switch lives in the settings card on this page: read the state again when the card is closed.
  function settingsClosed() {
    readInfo(false);
  }
  async function dismissAnswersNotice() {
    answersNotice = false;
    try {
      await api.dismissNotice('query_log_answers');
    } catch {
      /* the notice returns at the next visit */
    }
  }
  function showAnswerSwitch() {
    const d = document.querySelector<HTMLDetailsElement>('[data-testid="tuning-qlog"]');
    if (!d) return;
    d.open = true;
    d.scrollIntoView({ block: 'center' });
  }

  // REQ: T58.2 — rows keep their identity when new ones arrive above them (an open menu, and the focus a
  // toast gives back, belong to a row's buttons): the key is the query itself, numbered only for exact twins.
  const keyed = $derived.by(() => {
    const seen = new Map<string, number>();
    return rows.map((r) => {
      const base = `${r.tsUnixMicros}:${r.client}:${r.name}:${r.qtype}`;
      const n = (seen.get(base) ?? 0) + 1;
      seen.set(base, n);
      return { r, k: { base, n: `${base}:${n}` } };
    });
  });
  const maxMs = $derived(Math.max(1, ...rows.map((r) => r.totalMs)));
</script>

<div class="page">
  {#if comparing}
    <CompareDevices />
  {:else}
  <div class="page-head">
    <h1>Query log<HelpButton id="query-log" /></h1>
    <a class="pill-link" href={compareHref(clientSel.length >= 1 ? clientSel : [])} data-testid="open-compare">Compare devices</a>
    <!-- REQ: OBS-003 (T27.5, ADR-1007) — the store, its retention and its privacy level: an admin's. -->
    <TuningSettings which="qlog" onclose={settingsClosed} />
    <!-- REQ: OBS-902 (T26.12) - place each destination (country, city, owner) with this node's GeoIP databases. -->
    <span class="switch-track live-toggle">
      <label class="switch"><input type="checkbox" role="switch" data-testid="locate-toggle" checked={locate} onchange={(e) => setLocate(e.currentTarget.checked)} />Where answers point</label>
      <HelpButton id="query-log-locate" />
    </span>
    <span class="switch-track live-toggle">
      <label class="switch"><input type="checkbox" role="switch" bind:checked={live} />Live</label>
      <HelpButton id="live-view" />
      {#if live}<span class="badge {liveState === 'open' ? 'ok' : 'warn'}">{liveState === 'open' ? 'streaming' : liveState}</span>{/if}
    </span>
  </div>
  {#if answersNotice}
    <div class="notice small" data-testid="answers-notice">
      Query log rows now keep the address each answer pointed at (the Destination column), so the log shows where lookups led as well as who asked.
      <button type="button" class="link" data-testid="answers-notice-switch" onclick={showAnswerSwitch}>Open the switch</button>
      <HelpButton id="qlog-settings" />
      <button type="button" class="link" data-testid="answers-notice-dismiss" onclick={dismissAnswersNotice}>Dismiss</button>
    </div>
  {/if}
  {#if !recordAnswers}
    <p class="muted small" data-testid="answers-missing">
      Destination is empty because this node is not keeping answer addresses: the query log is off, its privacy level is above 0, or the switch "Keep the address each answer pointed at" is off. Rows written earlier keep what they recorded.
      <HelpButton id="query-log-answer" />
    </p>
  {/if}
  {#if unplacedWhy}
    <div class="notice small" data-testid="locate-unavailable" data-reason={unplaced} role="status">
      <b>{unplacedWhy.title}.</b>
      {unplacedWhy.body}
      {#if unplacedWhy.admin && can('admin')}
        <a class="pill-link" href={href('/settings', { tab: 'queries' })} data-testid="locate-setting-link">Open the GeoIP setting</a>
      {/if}
    </div>
  {/if}
  {#if liveIgnores}
    <div class="notice warn small">The live view ignores the Rcode, Since, Group, and Destination filters; it shows new queries as they happen.</div>
  {/if}
  {#if route.params.get('trace') && !live}
    <!-- REQ: OBS-017 — from a latency exemplar (Grafana) or an exported trace. -->
    <div class="notice small" data-testid="trace-filter">
      The query with trace ID <code>{route.params.get('trace')}</code><HelpButton id="exemplars" />
      <button type="button" class="link" onclick={clear}>Show all queries</button>
    </div>
  {/if}

  <form class="card filters" onsubmit={search}>
    <div class="fields">
      <label class="field grow">Name
        <input name="name" placeholder="ads.example.com" bind:value={name} />
      </label>
      <label class="field">Match
        <select name="match" bind:value={match}>
          <option value="substring">contains</option>
          <option value="exact">exactly</option>
          <option value="suffix">and subdomains</option>
          <option value="glob">wildcard (*)</option>
          <option value="regex">regex</option>
          <!-- REQ: OBS-003 (ADR-171) — the same five, negated: every query whose name does not match. -->
          <option value="!substring">does not contain</option>
          <option value="!exact">is not</option>
          <option value="!suffix">is not, or under</option>
          <option value="!glob">does not match wildcard</option>
          <option value="!regex">does not match regex</option>
        </select>
      </label>
      <div class="pair">
        <div class="field wide-pick">
          <span>Client<HelpButton id="query-log-clients" /></span>
          <Picker label="Client" testid="client-picker" items={clientItems} bind:selected={clientSel} custom={typedClient} placeholder="Search devices by name or address" />
        </div>
        <label class="not" title="Every client except these"><input type="checkbox" name="clientNot" bind:checked={clientNot} />not</label>
      </div>
      <label class="field">Destination<HelpButton id="query-log-answer" />
        <input name="answer" data-testid="answer-filter" placeholder="93.184.216.34" bind:value={answerQ} />
      </label>
      <div class="pair narrow">
        <label class="field">Type
          <input name="qtype" placeholder="A,AAAA" bind:value={qtype} />
        </label>
        <label class="not" title="Every type except these"><input type="checkbox" name="qtypeNot" bind:checked={qtypeNot} />not</label>
      </div>
      <div class="pair narrow">
        <label class="field">Rcode
          <input name="rcode" placeholder="NXDOMAIN" bind:value={rcode} />
        </label>
        <label class="not" title="Every response code except these"><input type="checkbox" name="rcodeNot" bind:checked={rcodeNot} />not</label>
      </div>
      <label class="field narrow">Slower than (ms)
        <input name="minLatency" type="number" min="0" bind:value={minLatency} />
      </label>
      {#if groups.length > 1}
        <div class="field">Group
          <Picker label="Group" testid="group-picker" multiple={false} clearable placeholder="Any group" hint="Type to search; empty means any group." items={groups.map((g) => ({ value: g.name, label: g.name, kind: 'groups' }))} selected={group ? [group] : []} onchange={(n) => { group = n[0] ?? ''; search(); }} />
        </div>
      {/if}
      <label class="field">Since
        <select name="from" bind:value={from} onchange={() => search()}>
          {#each RANGES as r (r.v)}<option value={r.v}>{r.l}</option>{/each}
        </select>
      </label>
    </div>
    <div class="row">
      <button type="button" class="chip" data-testid="status-not" aria-pressed={statusNot} title="Every status except the ones chosen" onclick={() => { statusNot = !statusNot; if (statuses.size) search(); }}>not</button>
      {#each STATUSES as s (s)}
        <button type="button" class="chip" aria-pressed={statuses.has(s)} onclick={() => toggleStatus(s)}>{s}</button>
      {/each}
      <span class="spacer"></span>
      <!-- Clear and Search stay together when the chips wrap (T33.6). -->
      <span class="go"><button type="button" onclick={clear}>Clear</button><button type="submit" class="primary">Search</button></span>
    </div>
  </form>

  <ErrorNote {error} />
  <ErrorNote error={actionError} />

  <section class="card">
    {#if rows.length === 0 && !loading}
      <p class="empty">No queries match.</p>
    {:else}
      <div class="table-wrap">
        <table class="log">
          <thead>
            <tr>
              <th>Time</th><th>Client</th><th>Name</th><th>Type</th><th>Destination</th><th>Status</th><th>Rule</th>
              <th class="num">Time taken</th><th></th>
            </tr>
          </thead>
          <tbody>
            {#each keyed as { r, k } (k.n)}
              <tr>
                <td class="nowrap" title={logDate(r.time)}>
                  {logTime(r.time)}
                  {#if r.node}<div class="muted small" title="The cluster node that answered">{r.node}</div>{/if}
                </td>
                <td class="nowrap">
                  <ClientChip ip={r.client} name={r.clientName} onchanged={(n) => renamed(r.client, n)} />
                  {#if r.group}<div class="group-chip small" style:--gc={groupColor(r.group)}>{r.group}</div>{/if}
                </td>
                <td class="name mono"><span class="nmi"><DomainIcon name={r.name} quiet={r.status === 'blocked'} /><span>{r.name}</span></span></td>
                <td>{r.qtype}</td>
                <td class="mono small nowrap" data-testid="answer-cell">{#if r.answer}<a href={href('/queries', { answer: r.answer, from: 'all' })} title="Every query whose answer was this address">{r.answer}</a>{#if locate}{#if r.location}{' '}<span class="place" data-testid="place" title={placeTitle(r.location)}>{placeShort(r.location) || '?'}{#if r.location.city}<span class="sr-only">, {r.location.city}</span>{/if}</span>{:else if r.locationUnavailable}{' '}<span class="muted" data-testid="place-unavailable" title={whyRowNotPlaced(r.locationUnavailable)}>·</span>{/if}{/if}{:else}<span class="muted">–</span>{/if}</td>
                <td>
                  <StatusBadge value={r.status} />
                  {#if r.rcode && r.rcode !== 'NOERROR'}<div><StatusBadge value={r.rcode} /></div>{/if}
                </td>
                <td class="small">{#if r.list}{r.list}<div class="muted">{r.rule}</div>{:else}<span class="muted">–</span>{/if}</td>
                <td class="num">
                  {ms(r.totalMs)}
                  <div class="timing" title={`upstream ${ms(r.upstreamMs)} of ${ms(r.totalMs)}`}>
                    <span class="own" style:width={`${((r.totalMs - r.upstreamMs) / maxMs) * 100}%`}></span>
                    <span class="up" style:width={`${(r.upstreamMs / maxMs) * 100}%`}></span>
                  </div>
                </td>
                <td class="nowrap">
                  <button class="link" onclick={() => explain(r)}>Why?</button>
                    <button type="button" class="icon-btn row-menu-btn" data-testid="row-menu-btn" data-rowkey={k.base} aria-haspopup="menu" aria-expanded={menu?.row === r} aria-label={`Actions for ${r.name} from ${r.clientName ?? r.client}`} onclick={(e) => (menu = { row: r, opener: e.currentTarget })}><span aria-hidden="true">⋯</span></button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
    <div class="row foot">
      <span class="muted small">
        {#if live}
          {`${num(rows.length)} live rows (newest ${MAX_LIVE} kept)`}{#if skipped}{` · ${num(skipped)} matching queries skipped to keep up`}{/if}
        {:else}
          {num(rows.length)} rows{#if missing.length}{` · not reached: ${missing.join(', ')}`}{/if}{#if scanned}{` · searched ${num(scanned.blocksRead)} of ${num(scanned.blocksTotal)} blocks in ${num(scanned.segments)} hourly files`}{/if}
        {/if}
      </span>
      <span class="spacer"></span>
      {#if cursor && !live}
        <button onclick={() => load(true)} disabled={loading}>{loading ? 'Loading…' : 'Older'}</button>
      {/if}
    </div>
  </section>
  {/if}
</div>

<!-- An each block, so the menu keeps its own row and button while it closes. -->
{#each menu ? [menu] : [] as m (m)}
  <RowMenu row={m.row} opener={m.opener} onclose={() => (menu = null)} onmore={explain} onaround={(r) => (around = { row: r, device: deviceOf(r), opener: m.opener })} oncompare={(r) => (location.hash = compareHref([deviceOf(r)]))} onask={(r) => void startAssistantFrom({ kind: 'queryRow', name: r.name, client: r.client, status: r.status, qtype: r.qtype, time: r.time, id: r.id ?? null }).catch((e) => (actionError = e))} ondone={done} onerror={(e) => (actionError = e)} />
{/each}
<Toasts />

{#if around}
  <BlockedAround row={around.row} device={around.device} onclose={closeAround} />
{/if}

{#if why}
  <Drawer title={`Why: ${why.name}`} onclose={() => (why = null)}>
    <ErrorNote error={whyError} />
    {#if explained}
      <p class="muted small">
        Explains how this query would be handled now; lists or settings may have changed since {logTime(why.time)}.
        Logged as <strong>{why.status}</strong>{why.list ? ` by ${why.list}` : ''}.
      </p>
      <ExplainView x={explained} />
      {#if can('operator')}
        <!-- REQ: FLT-005 (T6.12) — act on it: a quick rule for this device or its group. -->
        <section class="card quick-card">
          <h2>Make a quick rule<HelpButton id="quick-rules" /></h2>
          <QuickRuleForm domain={why.name} device={why.clientName ?? why.client} group={why.group ?? ''} />
        </section>
      {/if}
      <!-- REQ: DNS-006 (T6.13) — what the cache holds for this name, and flushing it. -->
      <div class="quick-card"><CacheCard name={why.name} compact /></div>
    {:else if !whyError}
      <p class="muted">Loading…</p>
    {/if}
  </Drawer>
{/if}

<style>
  .go {
    display: inline-flex;
    gap: var(--space-2);
    margin-left: auto;
  }
  /* REQ: OBS-039 — the mark and the name on one line; a long name wraps beside the mark. */
  .nmi {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    max-width: 100%;
  }
  .nmi > span:last-child {
    min-width: 0;
    overflow-wrap: anywhere;
  }
  .filters {
    display: grid;
    gap: 10px;
  }
  .fields {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
  }
  .fields .grow {
    flex: 2 1 220px;
  }
  .fields .field {
    flex: 1 1 130px;
  }
  .fields .narrow {
    flex: 1 1 90px;
  }
  /* A filter and its "not" box stay together when the row wraps. */
  .pair {
    display: flex;
    align-items: flex-end;
    gap: 6px;
    flex: 1 1 150px;
  }
  .pair.narrow {
    flex-basis: 110px;
  }
  .pair .field {
    flex: 1 1 auto;
    min-width: 0;
  }
  .wide-pick {
    min-width: 260px;
  }
  .not {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding-bottom: 8px;
    font-size: 12.5px;
    color: var(--muted);
    white-space: nowrap;
  }
  .chip {
    min-height: 28px;
    padding: 0 var(--space-3);
    border-radius: var(--radius-full);
    font-size: var(--type-label-size);
  }
  /* Selected: sky-soft with sky-strong text and edge (T33.6). */
  .chip[aria-pressed='true'] {
    background: var(--brand-sky-soft);
    color: var(--accent);
    border-color: var(--accent);
    font-weight: 600;
  }
  .log td {
    font-size: 13px;
  }
  .nowrap {
    white-space: nowrap;
  }
  /* The place of a destination: its country code, the rest on hover (and for a screen reader). */
  .place {
    display: inline-block;
    padding: 0 6px;
    border-radius: var(--radius-full);
    background: var(--surface-2);
    font-size: 11.5px;
    font-weight: 600;
    color: var(--text);
  }
  .name {
    word-break: break-all;
    min-width: 160px;
  }
  .timing {
    display: flex;
    justify-content: flex-end;
    height: 4px;
    margin-top: 3px;
    min-width: 60px;
  }
  .timing .own {
    background: var(--s-cached);
  }
  .timing .up {
    background: var(--s-forwarded);
  }
  .foot {
    margin-top: 10px;
  }
  .quick-card {
    margin-top: 16px;
  }
</style>
