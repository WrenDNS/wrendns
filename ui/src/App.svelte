<script lang="ts">
  // REQ: API-005 — the embedded web UI: sign-in/setup gate, navigation, pages.
  import type { Component } from 'svelte';
  import { api, type S } from './lib/api';
  import { session, refreshSession, signOut } from './lib/session.svelte';
  import { route, href } from './lib/router.svelte';
  import { poll } from './lib/poll';
  import Logo from './lib/components/Logo.svelte';
  import Wall from './pages/Wall.svelte';
  import Display from './pages/Display.svelte';
  import HelpButton from './lib/components/HelpButton.svelte';
  import Icon from './lib/components/Icon.svelte';
  import PauseControl from './lib/components/PauseControl.svelte';
  import AgentInbox from './lib/components/AgentInbox.svelte';
  import UpdateHost from './lib/components/UpdateHost.svelte';
  import PasswordPrompt from './lib/components/PasswordPrompt.svelte';
  import { watchUpdateReturn } from './lib/updates.svelte';
  import HealthIcon from './lib/components/HealthIcon.svelte';
  import { health, watchHealth } from './lib/health.svelte';
  import { refreshAssistantEntry, resetAssistantEntry } from './lib/assistant-entry.svelte';
  import AgentChanges from './pages/AgentChanges.svelte';
  import { navigate } from './lib/router.svelte';
  import { currentMode, loadMode, setMode } from './lib/mode.svelte';
  import { loadIconPrefs } from './lib/icons/prefs.svelte';
  import GuardedConfirm from './pages/GuardedConfirm.svelte';
  // REQ: API-906 (T31.22, ADR-1121) — companion pane host, menu store, and new-tab launch view.
  import CompanionPane from './lib/components/CompanionPane.svelte';
  import CompanionLaunch from './pages/CompanionLaunch.svelte';
  // REQ: DSC-918 (T31.24) — with the CMDB companion registered, Devices -> CMDB opens it and old CMDB links forward.
  import { cmdbCompanionOwns, cmdbForward } from './lib/cmdb-target';
  import {
    companionsState,
    companionShellHash,
    longestPrefixPage,
    markCompanionMenuClick,
    parseCompanionShellHash,
    refreshCompanions,
  } from './lib/companions.svelte';
  import Login from './pages/Login.svelte';
  import Setup from './pages/Setup.svelte';
  import Dashboard from './pages/Dashboard.svelte';
  import Traffic from './pages/Traffic.svelte';
  import Heatmap from './pages/Heatmap.svelte';
  import Flow from './pages/Flow.svelte';
  import Queries from './pages/Queries.svelte';
  import Explain from './pages/Explain.svelte';
  import Analyze from './pages/Analyze.svelte';
  import Clients from './pages/Clients.svelte';
  import Routers from './pages/Routers.svelte';
  import Networks from './pages/Networks.svelte';
  // REQ: OPS-008 (T51.3, ADR-1132) — DHCPv4 pools and reservations.
  import Dhcp from './pages/Dhcp.svelte';
  // REQ: DSC-001 (T25.2) — the network inventory's settings and status.
  import NetworkInventory from './pages/NetworkInventory.svelte';
  import Cmdb from './pages/Cmdb.svelte';
  import Locations from './pages/Locations.svelte';
  // REQ: OBS-901 (T26.3, ADR-958) — the live network map, a lazy chunk.
  import MapRoute from './pages/MapRoute.svelte';
  // REQ: OBS-902 (T26.5, ADR-958) — the world view, a lazy chunk with its map data.
  import WorldRoute from './pages/WorldRoute.svelte';
  import Anomalies from './pages/Anomalies.svelte';
  // REQ: AGT-901, API-913 (T59.3; ADR-1149; design §11) — troubleshooting assistant, a lazy chunk.
  import AssistantRoute from './pages/AssistantRoute.svelte';
  import Cluster from './pages/Cluster.svelte';
  import Cache from './pages/Cache.svelte';
  import Groups from './pages/Groups.svelte';
  import Lists from './pages/Lists.svelte';
  import Rules from './pages/Rules.svelte';
  import Upstreams from './pages/Upstreams.svelte';
  import LocalDns from './pages/LocalDns.svelte';
  import Settings from './pages/Settings.svelte';
  import Alerts from './pages/Alerts.svelte';

  // T6.8 — the sidebar in sections, each page with an icon.
  const pages: { path: string; label: string; page: Component; icon: string; section: string }[] = [
    { path: '/', label: 'Dashboard', page: Dashboard, icon: 'dashboard', section: 'Monitor' },
    { path: '/traffic', label: 'Traffic map', page: Traffic, icon: 'traffic', section: 'Monitor' },
    { path: '/map', label: 'Network map', page: MapRoute, icon: 'map', section: 'Monitor' },
    { path: '/world', label: 'World view', page: WorldRoute, icon: 'world', section: 'Monitor' },
    { path: '/heatmap', label: 'Heatmap', page: Heatmap, icon: 'heatmap', section: 'Monitor' },
    { path: '/flow', label: 'Flow', page: Flow, icon: 'flow', section: 'Monitor' },
    { path: '/queries', label: 'Query log', page: Queries, icon: 'queries', section: 'Monitor' },
    { path: '/analyze', label: 'Analyze', page: Analyze, icon: 'analyze', section: 'Monitor' },
    { path: '/explain', label: 'Explain', page: Explain, icon: 'explain', section: 'Monitor' },
    { path: '/anomalies', label: 'Anomalies', page: Anomalies, icon: 'anomalies', section: 'Monitor' },
    { path: '/assistant', label: 'Assistant', page: AssistantRoute, icon: 'assistant', section: 'Monitor' },
    { path: '/clients', label: 'Clients', page: Clients, icon: 'clients', section: 'Devices' },
    // REQ: API-013 (T24.15) — the networks the routers report, beside Clients.
    { path: '/networks', label: 'Networks', page: Networks, icon: 'networks', section: 'Devices' },
    // REQ: OPS-008 (T51.3, ADR-1132) — DHCPv4 address pools and reservations.
    { path: '/dhcp', label: 'DHCP', page: Dhcp, icon: 'networks', section: 'Devices' },
    // REQ: DSC-001 (T25.2, ADR-907) — the network inventory: its settings (admins) and status.
    { path: '/network-inventory', label: 'Network inventory', page: NetworkInventory, icon: 'inventory', section: 'Devices' },
    // REQ: DSC-901, DSC-902, DSC-903 (T31.2) — the CMDB: one record for each thing on the network, its sources
    // side by side, and the link, unlink, merge and split that fix a wrong one.
    { path: '/cmdb', label: 'CMDB', page: Cmdb, icon: 'cmdb', section: 'Devices' },
    // REQ: DSC-914 (T36.10c) — the locations and the device names each composes.
    { path: '/locations', label: 'Locations', page: Locations, icon: 'map', section: 'Devices' },
    { path: '/groups', label: 'Groups', page: Groups, icon: 'groups', section: 'Devices' },
    // REQ: API-016 (T23.8) — router integrations: the devices' names come from them.
    { path: '/routers', label: 'Routers', page: Routers, icon: 'router', section: 'Devices' },
    { path: '/lists', label: 'Lists', page: Lists, icon: 'lists', section: 'Filtering & DNS' },
    { path: '/rules', label: 'Quick rules', page: Rules, icon: 'rules', section: 'Filtering & DNS' },
    { path: '/upstreams', label: 'Upstreams', page: Upstreams, icon: 'upstreams', section: 'Filtering & DNS' },
    { path: '/local-dns', label: 'Names on your network', page: LocalDns, icon: 'names', section: 'Filtering & DNS' },
    { path: '/cluster', label: 'Cluster', page: Cluster, icon: 'cluster', section: 'System' },
    { path: '/alerts', label: 'Alerts', page: Alerts, icon: 'bell', section: 'System' },
    { path: '/agent-changes', label: 'Agent changes', page: AgentChanges, icon: 'inbox', section: 'System' },
    { path: '/cache', label: 'Cache', page: Cache, icon: 'cache', section: 'System' },
    { path: '/settings', label: 'Settings', page: Settings, icon: 'settings', section: 'System' },
  ];
  const sections = [...new Set(pages.map((p) => p.section))];

  // Top bar search: a name or a client, shown in the query log.
  let search = $state('');
  function doSearch(e: SubmitEvent) {
    e.preventDefault();
    const q = search.trim();
    if (!q) return;
    const key = /^[0-9a-f:.]+$/i.test(q) && /[.:]/.test(q) && !/[g-z]/i.test(q) ? 'client' : 'name';
    navigate('/queries', { [key]: q });
    search = '';
  }
  const initials = $derived(
    (session.user?.username ?? '?')
      .split(/[\s._-]+/)
      .filter(Boolean)
      .slice(0, 2)
      .map((w) => w[0]?.toUpperCase())
      .join(''),
  );
  const companionTarget = $derived(parseCompanionShellHash(route.raw));
  const enabledCompanions = $derived(companionsState.items.filter((c) => c.enabled !== false));
  const activeCompanion = $derived(
    companionTarget ? enabledCompanions.find((c) => c.id === companionTarget.id) ?? null : null,
  );
  const allSections = $derived(
    enabledCompanions.some((c) => c.section === 'Companions')
      ? [...sections, 'Companions']
      : sections,
  );
  const current = $derived(pages.find((p) => p.path === route.path) ?? pages[0]);
  // REQ: DSC-918 (T31.24, owner decision 2026-12-18) — the CMDB companion owns the CMDB: its entry takes the
  // built-in CMDB's place in the menu (or its own section's), and the built-in address forwards to it.
  const cmdbOwned = $derived(cmdbCompanionOwns());
  const cmdbEntry = $derived(cmdbOwned ? enabledCompanions.find((c) => c.id === 'cmdb') ?? null : null);
  // The Devices slot where the built-in CMDB sat: the companion's entry is drawn there, not again below.
  const cmdbInSlot = $derived(cmdbEntry !== null && cmdbEntry.section === 'Devices');
  $effect(() => {
    const to = cmdbForward(route.path, route.params);
    if (to) navigate(to, undefined, true);
  });

  let menuOpen = $state(false);
  let info = $state<S['SystemInfo'] | null>(null);

  // Theme (brand: Day and Night): follows the system unless chosen; the choice is kept per viewer,
  // in this browser (`wrendns.theme`; `theme` is what earlier builds stored).
  const THEMES = ['auto', 'light', 'dark'] as const;
  type Theme = (typeof THEMES)[number];
  const THEME_NAME: Record<Theme, string> = { auto: 'System', light: 'Day', dark: 'Night' };
  function stored(): Theme | null {
    try {
      const v = localStorage.getItem('wrendns.theme') ?? localStorage.getItem('theme');
      return THEMES.find((t) => t === v && t !== 'auto') ?? null;
    } catch {
      return null;
    }
  }
  let theme = $state<Theme>(stored() ?? 'auto');
  $effect(() => {
    if (theme === 'auto') delete document.documentElement.dataset.theme;
    else document.documentElement.dataset.theme = theme;
    try {
      localStorage.removeItem('theme');
      if (theme === 'auto') localStorage.removeItem('wrendns.theme');
      else localStorage.setItem('wrendns.theme', theme);
    } catch {
      // Private mode: the choice lasts for this page only.
    }
  });
  const nextTheme = $derived<Theme>(theme === 'auto' ? 'dark' : theme === 'dark' ? 'light' : 'auto');

  // REQ: API-910 (ADR-1125 point 25a) — an OIDC return's outcome and code-wait handle leave the address
  // before anything renders, whether or not a session is still open.
  watchUpdateReturn();
  void refreshSession();

  // Each user has their own Simple/Advanced choice, and their own domain icon choice (OBS-039).
  $effect(() => {
    void session.user?.username;
    loadMode();
    loadIconPrefs();
  });

  $effect(() => {
    if (session.user) {
      // Refreshed every minute: the masked-client-IP banner (OPS-003) can come and go, and at
      // once when maintenance starts or ends (OPS-010).
      const stop = poll(() => api.info().then((i) => (info = i)), 60_000);
      const changed = () => void api.info().then((i) => (info = i)).catch(() => {});
      window.addEventListener('wrendns:maintenance-changed', changed);
      return () => {
        stop();
        window.removeEventListener('wrendns:maintenance-changed', changed);
      };
    }
  });

  // T6.8 — count badges in the sidebar: anomalies found in the last day that nobody has
  // acknowledged yet (OBS-014), lists that fail to download. Best effort: a failed call just
  // hides the badge.
  let badges = $state<Record<string, number>>({});
  async function loadBadges() {
    const [a, l] = await Promise.all([api.anomalies('-24h', false).catch(() => null), api.lists().catch(() => null)]);
    badges = {
      // REQ: OBS-036 — informational findings (a chatty loop) aren't counted.
      '/anomalies': a?.items.filter((x) => !x.informational).length ?? 0,
      '/lists': l?.items.filter((x) => x.state === 'failed').length ?? 0,
    };
  }
  $effect(() => {
    if (session.user) {
      const stop = poll(loadBadges, 60_000);
      // The Anomalies page says when someone acknowledged a finding.
      const changed = () => void loadBadges();
      window.addEventListener('wrendns:anomalies-changed', changed);
      // REQ: API-906 (T31.22) — refresh companion menu entries when signed in or changed.
      const stopComp = poll(refreshCompanions, 60_000);
      const compChanged = () => void refreshCompanions();
      window.addEventListener('wrendns:companions-changed', compChanged);
      return () => {
        stop();
        stopComp();
        window.removeEventListener('wrendns:anomalies-changed', changed);
        window.removeEventListener('wrendns:companions-changed', compChanged);
      };
    }
  });

  // REQ: OBS-015 — health for the sidebar icon and the phone menu's dot.
  $effect(() => {
    if (session.user) return watchHealth();
  });
  // REQ: API-913, AGT-901 (T59.5) — availability for "Ask the assistant about this" entry points.
  $effect(() => {
    if (!session.user || session.user.display) {
      resetAssistantEntry();
      return;
    }
    const stop = poll(() => refreshAssistantEntry(), 60_000);
    const changed = () => void refreshAssistantEntry();
    window.addEventListener('wrendns:assistant-changed', changed);
    return () => {
      stop();
      window.removeEventListener('wrendns:assistant-changed', changed);
      resetAssistantEntry();
    };
  });
  const unwell = $derived(health.value && health.value.level !== 'healthy' ? health.value.level : null);

  $effect(() => {
    void route.path;
    menuOpen = false;
  });
  // On phones the menu covers the page and its own button: any link in it closes it (also the
  // page you're already on, which changes no route), as do the dimmed page beside it and Esc.
  const closeMenu = () => (menuOpen = false);
</script>

<svelte:window
  onkeydown={(e) => {
    if (e.key === 'Escape' && menuOpen) closeMenu();
  }}
/>

{#if !session.loaded}
  <p class="empty">Loading…</p>
{:else if session.error && !session.user}
  <main class="center">
    <div class="notice bad">Can't reach WrenDNS: {session.error}</div>
    <button onclick={refreshSession}>Retry</button>
  </main>
{:else if route.path === '/display'}
  <!-- REQ: OBS-035 (T14.13) — a wall display's link, signed in or not. -->
  <Display />
{:else if route.path === '/guarded-confirm'}
  <!-- REQ: API-902 (T27.13) - a guarded window change's confirm step, opened on the new address: the
       single-use token in the fragment stands in for a session there. -->
  <GuardedConfirm />
{:else if route.path.startsWith('/c-launch/')}
  <!-- REQ: API-906 (T31.22, §7.14.11, P5) — new-tab companion launch confirmation; keeps nonce in memory across local login. -->
  <CompanionLaunch />
{:else if session.setupRequired}
  <Setup />
{:else if !session.user}
  <Login />
{:else if route.path === '/wall' || session.user.display}
  <!-- REQ: OBS-035 — the wall display: signed in like any page, without the navigation. -->
  <Wall />
{:else}
  <div class="layout" class:open={menuOpen}>
    {#if menuOpen}
      <button type="button" class="scrim" aria-label="Close the menu" data-testid="menu-scrim" onclick={closeMenu}></button>
    {/if}
    <nav class="side" aria-label="Main">
      <a class="brand" href="#/" onclick={closeMenu} aria-label="WrenDNS, home"><span class="full"><Logo /></span><span class="mini"><Logo variant="mark" /></span></a>
      <!-- REQ: API-906 (issue #555, ADR-1236) — a companion that is only a link opens its own address in a new tab.
           Over the remote connection that address leads nowhere, so the entry goes to a page that says so. -->
      {#snippet companionLink(c: S['CompanionEntry'])}
        {@const away = c.open === 'home_only'}
        <a
          class="nav"
          href={away ? companionShellHash(c.id, { path: '/', query: '', fragment: '' }) : c.origin}
          target={away ? undefined : '_blank'}
          rel="noopener noreferrer"
          title={away ? undefined : `Opens ${c.origin} in a new tab`}
          data-testid={`nav-companion-${c.id}`}
          onclick={closeMenu}
        >
          <Icon name={c.icon} />
          <span>{c.label}</span>
          {#if away}
            <b class="count" title="Available at home">Home</b>
          {:else if c.state !== 'available'}
            <b class="count alert" title="Its address does not answer">!</b>
          {:else}
            <span class="sr-only">(opens in a new tab)</span>
          {/if}
        </a>
      {/snippet}
      {#snippet companionEntries(c: S['CompanionEntry'])}
        {@const cPages = c.pages.slice(0, 16)}
        {@const navPath = companionsState.activeId === c.id ? companionsState.activePath : companionTarget?.id === c.id ? companionTarget.route.path : ''}
        {@const activePageId = companionTarget?.id === c.id ? longestPrefixPage(cPages, navPath) : null}
        {#each cPages as cp (cp.id)}
          <a
            class="nav"
            href={companionShellHash(c.id, { path: cp.path, query: '', fragment: '' })}
            aria-current={activePageId === cp.id ? 'page' : undefined}
            data-testid={`nav-companion-${c.id}-${cp.id}`}
            onclick={() => {
              markCompanionMenuClick();
              closeMenu();
            }}
          >
            <Icon name={c.icon} />
            <span>{cPages.length === 1 ? c.label : `${c.label} · ${cp.label}`}</span>
            {#if c.open === 'home_only'}
              <b class="count" title="Available at home">Home</b>
            {:else if c.state !== 'available'}
              <b class="count" class:alert={c.state === 'unavailable' || c.state === 'licence_ended'} title={`Companion state: ${c.state}`}>!</b>
            {/if}
          </a>
        {/each}
      {/snippet}
      {#each allSections as sec (sec)}
        <div class="section">{sec}</div>
        {#each pages.filter((p) => p.section === sec) as p (p.path)}
          {#if p.path === '/cmdb' && cmdbOwned}
            <!-- REQ: DSC-918 (T31.24) — the built-in CMDB leaves the menu while the companion owns it: its entry is here. -->
            {#if cmdbInSlot && cmdbEntry}{@render companionEntries(cmdbEntry)}{/if}
          {:else}
            <a class="nav" href={href(p.path)} aria-current={!companionTarget && current.path === p.path ? 'page' : undefined} onclick={closeMenu}>
              <Icon name={p.icon} /> <span>{p.label}</span>
              {#if badges[p.path]}
                <b class="count" class:alert={p.path === '/lists'} title={p.path === '/lists' ? 'lists failing to download' : 'new anomalies in the last 24 hours (not acknowledged)'}>{badges[p.path]}</b>
              {/if}
            </a>
          {/if}
        {/each}
        {#each enabledCompanions.filter((c) => c.section === sec && !(cmdbInSlot && c.id === 'cmdb')) as c (c.id)}
          {#if c.link}{@render companionLink(c)}{:else}{@render companionEntries(c)}{/if}
        {/each}
      {/each}
      <!-- On phones the header has no room: the detail level lives in the menu. -->
      <span class="mode mode-nav small" role="group" aria-label="Detail level (menu)">
        <button class="link small" aria-pressed={currentMode() === 'simple'} onclick={() => setMode('simple')}>Simple view</button>
        <button class="link small" aria-pressed={currentMode() === 'advanced'} onclick={() => setMode('advanced')}>Advanced view</button>
      </span>
      <span class="spacer"></span>
      <!-- The project: plain links, nothing is fetched (works on an offline network). -->
      <div class="project-links">
        <!-- REQ: OBS-015 — health first: status, set apart from the links out. -->
        <HealthIcon />
        <span class="links-gap" aria-hidden="true"></span>
        <a href="https://github.com/nbacheller/wrendns" target="_blank" rel="noreferrer" aria-label="WrenDNS on GitHub" title="WrenDNS on GitHub">
          <svg viewBox="0 0 16 16" width="18" height="18" aria-hidden="true"><path fill="currentColor" d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z" /></svg>
        </a>
        <a href="https://wrendns.com/" target="_blank" rel="noreferrer" aria-label="Project site and guides" title="Project site and guides">
          <Icon name="book" size={18} />
        </a>
      </div>
      <!-- REQ: OPS-004 (ADR-046) — which build this is, and whether a newer one exists. -->
      {#if info?.build}
        <a class="build small" href="#/settings?tab=system" data-testid="build-footer" onclick={closeMenu} title={`commit ${info.build.commit}, ${info.build.target}`}>
          {#if info.node}<span class="node"
              >{info.node}<!-- REQ: CLU-002 — in a cluster, which kind of node this UI belongs to. -->{#if info.cluster}<span
                  class="role"
                  class:primary={info.cluster.primary}
                  data-testid="node-role"
                  title={info.cluster.primary
                    ? `the primary of cluster ${info.cluster.name} (site ${info.cluster.site}): configuration changes are made here`
                    : `a replica in site ${info.cluster.site}: changes you save here are sent to the primary, which applies them for every node`}
                  >{info.cluster.primary ? 'primary' : 'replica'}</span
                >{/if}</span
            >{/if}
          <span>{info.build.version} · {info.build.commit}</span>
          {#if info.update?.state === 'available'}<span class="pill">update</span>{/if}
        </a>
      {/if}
    </nav>
    <header class="top">
      <button class="icon-btn menu" aria-label={unwell ? `Menu (health: ${unwell})` : 'Menu'} aria-expanded={menuOpen} onclick={() => (menuOpen = !menuOpen)}
        ><Icon name="menu" />{#if unwell}<span class="menu-dot {unwell}" data-testid="menu-health-dot"></span>{/if}</button
      >
      <form class="search" role="search" onsubmit={doSearch}>
        <Icon name="search" size={16} />
        <input aria-label="Search names or clients" placeholder="Search a name or client…" bind:value={search} />
      </form>
      <span class="spacer"></span>
      <span class="mode seg small" role="group" aria-label="Detail level">
        <button aria-pressed={currentMode() === 'simple'} onclick={() => setMode('simple')}>Simple</button>
        <button aria-pressed={currentMode() === 'advanced'} onclick={() => setMode('advanced')}>Advanced</button>
      </span>
      <HelpButton id="simple-advanced" />
      <AgentInbox />
      <PauseControl />
      {#if currentMode() === 'advanced'}
        <!-- REQ: OBS-035 — the wall display (full screen, for a monitor). -->
        <button class="icon-btn" onclick={() => navigate('/wall')} title="Wall display (full screen, for a monitor)" aria-label="Wall display" data-testid="open-wall"
          ><Icon name="wall" /></button
        >
      {/if}
      <button
        class="icon-btn"
        data-testid="theme-toggle"
        data-theme-choice={theme}
        onclick={() => (theme = nextTheme)}
        title={`Theme: ${THEME_NAME[theme]} (click for ${THEME_NAME[nextTheme]})`}
        aria-label={`Theme: ${THEME_NAME[theme]}`}
      >
        <Icon name={theme === 'dark' ? 'moon' : theme === 'light' ? 'sun' : 'auto'} />
      </button>
      <span class="who">
        <span class="avatar" aria-hidden="true">{initials}</span>
        <span class="who-text"><strong>{session.user.username}</strong><span class="role muted small">{session.user.role}</span></span>
      </span>
      <button class="icon-btn" onclick={signOut} title="Sign out" aria-label="Sign out"><Icon name="logout" /></button>
    </header>
    <main class="content">
      {#if info && !info.queryLog}
        <div class="notice warn banner">The query log is off on this node: the query log and "Why?" from history are unavailable.</div>
      {/if}
      {#if info?.clientIpsMasked}
        {@const m = info.clientIpsMasked}
        <div class="notice warn banner" data-testid="masked-banner">
          <strong>Client IPs appear masked.</strong>
          {m.sharePercent}% of the last {m.queries} queries came from {m.sources.join(', ')}, which look like
          infrastructure (a Kubernetes node, a Docker bridge, or a router forwarding DNS) rather than devices.
          Per-device statistics and rules see those addresses instead of your devices.
          <a href="https://github.com/nbacheller/wrendns/blob/main/docs/running.md#seeing-real-client-ips" target="_blank" rel="noreferrer">How to fix it</a><HelpButton id="masked-clients" />
        </div>
      {/if}
      {#if info?.maintenance && current.path !== '/cluster'}
        <!-- REQ: OPS-010 — the node serving this UI is in maintenance (the Cluster page has its own, with actions). -->
        <div class="notice warn banner" data-testid="maintenance-app-banner">
          <strong>This node is in maintenance</strong> ({info.maintenance.reason}): it reports not ready and keeps answering DNS;
          its alerts are paused. <a href="#/cluster">Cluster</a><HelpButton id="maintenance" />
        </div>
      {/if}
      {#if companionTarget}
        {#if activeCompanion?.link}
          <div class="card notice" data-testid="companion-link-page">
            {#if activeCompanion.open === 'home_only'}
              <p><strong>Available at home.</strong> {activeCompanion.label} is a link to an address on your home network.</p>
            {:else}
              <p>{activeCompanion.label} opens in a tab of its own.</p>
              <a href={activeCompanion.origin} target="_blank" rel="noopener noreferrer">Open {activeCompanion.label} in a new tab</a>
            {/if}
          </div>
        {:else if activeCompanion}
          {#key activeCompanion.id}
            <CompanionPane
              companion={activeCompanion}
              nodeName={info?.node ?? ''}
              homeDomain={companionsState.homeDomain}
              targetRoute={companionTarget.route}
            />
          {/key}
        {:else if !companionsState.loaded}
          <p class="empty">Loading companion…</p>
        {:else}
          <div class="card notice warn" data-testid="companion-not-found">
            Companion <code>{companionTarget.id}</code> is not registered, is disabled, or requires a higher role.
          </div>
        {/if}
      {:else}
        {#key current.path}
          <current.page />
        {/key}
      {/if}
      <!-- REQ: API-910 (T43.7) — the update dialog and its views, a lazy chunk loaded at the first click. -->
      <UpdateHost />
      <PasswordPrompt />
    </main>
  </div>
{/if}

<style>
  .layout {
    display: grid;
    grid-template-columns: 232px minmax(0, 1fr);
    grid-template-rows: auto 1fr;
    grid-template-areas: 'side top' 'side content';
    min-height: 100vh;
  }
  /* Sidebar: light (surface-raised), sectioned; the current page is sky-soft with sky-strong text. */
  .side {
    grid-area: side;
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 16px 12px;
    background: var(--side-bg);
    color: var(--side-text);
    border-right: 1px solid var(--border);
    position: sticky;
    top: 0;
    height: 100vh;
    overflow-y: auto;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 4px 10px 14px;
    color: var(--text);
  }
  .brand .mini {
    display: none;
  }
  .brand:hover {
    text-decoration: none;
  }
  .section {
    /* Sentence case, the label style (T33.6): never all caps. */
    margin: var(--space-4) var(--space-3) var(--space-1);
    font-size: var(--type-label-size);
    font-weight: var(--type-label-weight);
    color: var(--side-muted);
  }
  .nav {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    padding: var(--space-2) var(--space-3);
    border-radius: var(--radius-md);
    color: var(--side-text);
  }
  .nav:hover {
    background: var(--side-hover);
    text-decoration: none;
  }
  .nav[aria-current='page'] {
    background: var(--nav-current-bg);
    color: var(--nav-current-text);
    font-weight: 600;
  }
  .nav {
    position: relative;
  }
  .count {
    margin-left: auto;
    min-width: 20px;
    padding: 0 var(--space-1);
    border-radius: var(--radius-sm);
    background: var(--warn-soft);
    color: var(--warn);
    border: 1px solid var(--warn);
    font-size: var(--type-label-size);
    line-height: 18px;
    text-align: center;
  }
  .count.alert {
    background: var(--bad-soft);
    color: var(--bad);
    border-color: var(--bad);
  }
  .project-links {
    display: flex;
    gap: var(--space-1);
    margin-top: var(--space-4);
  }
  .project-links a {
    display: grid;
    place-items: center;
    width: 34px;
    height: 36px;
    border-radius: var(--radius-md);
    color: var(--side-muted);
  }
  .project-links a:hover,
  .project-links a:focus-visible {
    background: var(--side-hover);
    color: var(--side-text);
  }
  .links-gap {
    width: 1px;
    margin: var(--space-2) var(--space-1);
    background: var(--border);
  }
  .menu {
    position: relative;
  }
  /* REQ: OBS-015 — on phones the sidebar is hidden: a dot on the menu button when not healthy. */
  .menu-dot {
    position: absolute;
    top: 4px;
    right: 4px;
    width: 9px;
    height: 9px;
    border-radius: 50%;
    background: var(--warn);
    border: 2px solid var(--surface);
  }
  .menu-dot.severe {
    background: var(--bad);
  }
  .project-links + .build {
    margin-top: var(--space-2);
  }
  .build {
    display: grid;
    gap: 2px;
    margin-top: var(--space-4);
    padding: var(--space-3);
    border-radius: var(--radius-md);
    background: var(--side-hover);
    color: var(--side-muted);
  }
  .build:hover {
    text-decoration: none;
    color: var(--side-text);
  }
  .build .node {
    color: var(--side-text);
    font-weight: 600;
  }
  .role {
    margin-left: var(--space-2);
    padding: 0 var(--space-1);
    border: 1px solid var(--side-muted);
    border-radius: var(--radius-sm);
    color: var(--side-muted);
    font-size: var(--type-label-size);
    font-weight: 600;
  }
  .role.primary {
    border-color: var(--side-text);
    color: var(--side-text);
  }
  .pill {
    justify-self: start;
    padding: 0 var(--space-2);
    border-radius: var(--radius-sm);
    background: var(--warn-soft);
    color: var(--warn);
    border: 1px solid var(--warn);
    font-weight: 600;
  }
  /* Top bar: light, borderless. */
  .top {
    grid-area: top;
    display: flex;
    align-items: center;
    gap: var(--space-3);
    padding: var(--space-3) var(--space-6);
    background: var(--bg);
    position: sticky;
    top: 0;
    z-index: 10;
  }
  .search {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    padding: 0 var(--space-3);
    width: min(360px, 40vw);
    border-radius: var(--radius-full);
    border: 1px solid var(--border-strong);
    background: var(--surface);
    color: var(--muted);
  }
  .search input {
    border: 0;
    background: transparent;
    padding: 0;
    flex: 1;
    min-height: 34px;
  }
  /* The ring goes round the whole search box, 2px outside it, instead of round the bare input. */
  .search input:focus-visible {
    outline: none;
  }
  .search:focus-within {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }
  .who {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    padding-left: var(--space-2);
  }
  .avatar {
    display: inline-grid;
    place-items: center;
    width: 36px;
    height: 36px;
    border-radius: var(--radius-full);
    background: var(--brand-sky-soft);
    color: var(--text);
    font-weight: 700;
    font-size: var(--type-label-size);
  }
  .who-text {
    display: grid;
    line-height: 1.2;
  }
  .who-text .small {
    text-transform: capitalize;
  }
  .menu {
    display: none;
  }
  /* The page beside the open phone menu: dimmed, and a tap closes the menu. */
  .scrim {
    display: none;
  }
  .content {
    grid-area: content;
    padding: var(--space-2) var(--space-6) var(--space-8);
    min-width: 0;
  }
  .mode {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
  }
  .mode-nav {
    display: none;
  }
  .mode-nav button[aria-pressed='true'] {
    font-weight: 700;
    text-decoration: underline;
  }
  .side .mode-nav button {
    color: var(--side-text);
  }
  .banner {
    margin-bottom: var(--space-4);
  }
  .center {
    min-height: 100vh;
    display: grid;
    place-content: center;
    gap: var(--space-3);
    padding: var(--space-4);
  }

  /* Medium widths: the sidebar shrinks to icons. */
  @media (max-width: 1100px) and (min-width: 761px) {
    .layout {
      grid-template-columns: 72px minmax(0, 1fr);
    }
    .brand .full {
      display: none;
    }
    .brand .mini {
      display: inline-flex;
    }
    .nav span,
    .count,
    .section,
    .build {
      display: none;
    }
    .nav {
      justify-content: center;
      padding: 10px;
    }
    .brand {
      justify-content: center;
      padding: 4px 0 14px;
    }
    /* Health and the project links stack in the narrow sidebar. */
    .project-links {
      flex-direction: column;
      align-items: center;
    }
    .links-gap {
      width: 20px;
      height: 1px;
      margin: 4px 0;
    }
  }
  @media (max-width: 760px) {
    .layout {
      grid-template-columns: minmax(0, 1fr);
      grid-template-areas: 'top' 'content';
    }
    .menu {
      display: inline-grid;
    }
    .top .mode,
    .who-text,
    .top :global(.help-btn) {
      display: none;
    }
    .top {
      gap: var(--space-2);
      padding: var(--space-3);
    }
    .search {
      width: auto;
      flex: 1;
      min-width: 0;
    }
    .search input {
      width: 100%;
      min-width: 0;
    }
    .spacer {
      display: none;
    }
    .side {
      display: none;
      position: fixed;
      top: 0;
      left: 0;
      bottom: 0;
      height: auto;
      width: min(270px, 82vw);
      z-index: 15;
      box-shadow: var(--shadow-float);
    }
    .mode-nav {
      display: flex;
      margin-top: var(--space-3);
      padding: 0 var(--space-3);
    }
    .layout.open .side {
      display: flex;
    }
    .scrim {
      display: block;
      position: fixed;
      inset: 0;
      z-index: 14;
      min-height: 0;
      padding: 0;
      border: 0;
      border-radius: 0;
      /* The page beside the menu washes out to the page colour: no dark scrim (airy, T33.6). */
      background: color-mix(in srgb, var(--bg) 70%, transparent);
      cursor: default;
    }
    .content {
      padding: var(--space-2) var(--space-3) var(--space-6);
    }
  }
</style>
