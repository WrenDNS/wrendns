<script lang="ts">
  // REQ: OBS-902 (T26.5, ADR-958, ADR-959, ADR-970) - the world view: arcs from the network to
  // the countries answers point at, wider and denser for more lookups, coloured and shaped by how
  // slow they were. A dot grid from a baked-in land mask (no tiles, fonts or scripts from outside).
  // Without a GeoIP database it says so, with the admin's link to the setting; while the answer
  // address isn't recorded (ADR-970) it shows only where the upstreams are, labelled as that.
  // Reduced motion and a hidden tab stop the pulses; the table of countries is the same data in words.
  import { api, ApiError } from '../lib/api';
  import { route, navigate, href } from '../lib/router.svelte';
  import { poll } from '../lib/poll';
  import { can } from '../lib/session.svelte';
  import { num, pct } from '../lib/format';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import HelpButton from '../lib/components/HelpButton.svelte';
  import { HEALTH_ORDER, HEALTH_SHAPE, HEALTH_SHORT, HEALTH_WORDS, animatedBudget, rate } from '../lib/map';
  import {
    VIEW_H,
    VIEW_W,
    cityDots,
    cityRows,
    countryName,
    groupUpstreams,
    landPath,
    place,
    placeMarkers,
    summary,
    UNPLACED_WORDS,
    upstreamsOnly,
    whyUnavailable,
    type World,
  } from '../lib/world-core';
  import { ensureWorldAtlas, worldAtlas } from '../lib/world-atlas.svelte';
  import { HOME_COUNTRY_LINK } from '../lib/home-link';

  const nodeFilter = $derived(route.params.get('node') ?? '');
  const healthFilter = $derived((HEALTH_ORDER as string[]).find((h) => h === route.params.get('health')) ?? '');
  const tableView = $derived(route.params.get('view') === 'table');
  // REQ: OBS-902 (T26.12, ADR-1122 section 6) - the Owners table (a network owner database) and the Cities layer (a city database).
  const ownersView = $derived(route.params.get('view') === 'owners');
  const showUpstreams = $derived(route.params.get('upstreams') !== '0');
  const showCities = $derived(route.params.get('cities') !== '0');
  function setParams(change: Record<string, string | undefined>) {
    const p: Record<string, string | undefined> = {};
    for (const k of ['node', 'health', 'view', 'upstreams', 'cities']) p[k] = route.params.get(k) ?? undefined;
    navigate('/world', { ...p, ...change }, true);
  }

  let raw = $state<World | null>(null);
  let error = $state<unknown>(null);
  let off = $state(false);
  let hidden = $state(typeof document !== 'undefined' && document.visibilityState === 'hidden');
  let userPaused = $state(false);
  let reduced = $state(typeof matchMedia !== 'undefined' && matchMedia('(prefers-reduced-motion: reduce)').matches);
  let nodes = $state<string[]>([]);

  let seq = 0;
  async function fetchWorld(node: string) {
    const mine = ++seq;
    try {
      const w = await api.mapWorld(node ? { node } : {});
      if (mine !== seq) return;
      raw = w;
      error = null;
      off = false;
    } catch (e) {
      if (mine !== seq) return;
      if (e instanceof ApiError && e.code === 'map_disabled') {
        off = true;
        raw = null;
        error = null;
      } else error = e;
    }
  }
  $effect(() => {
    const node = nodeFilter;
    const stop = poll(() => fetchWorld(node), 5000);
    return () => {
      seq++;
      stop();
    };
  });
  // The nodes the filter offers: the resolvers of the network map.
  $effect(() => {
    api
      .map()
      .then((s) => (nodes = s.nodes.filter((n) => n.kind === 'resolver' && n.node).map((n) => n.node as string)))
      .catch(() => {});
  });
  $effect(() => {
    const onVis = () => (hidden = document.visibilityState === 'hidden');
    document.addEventListener('visibilitychange', onVis);
    const mq = matchMedia('(prefers-reduced-motion: reduce)');
    const onMq = () => (reduced = mq.matches);
    mq.addEventListener('change', onMq);
    return () => {
      document.removeEventListener('visibilitychange', onVis);
      mq.removeEventListener('change', onMq);
    };
  });

  $effect(() => {
    ensureWorldAtlas();
  });

  const land = $derived(worldAtlas.ready ? landPath() : '');
  const cores = typeof navigator !== 'undefined' ? navigator.hardwareConcurrency : undefined;
  const w = $derived<World | null>(
    raw ? { ...raw, regions: raw.regions.filter((r) => !healthFilter || r.health === healthFilter) } : null,
  );
  const placed = $derived(worldAtlas.ready && w ? place(w, { maxAnimated: animatedBudget(cores) }) : null);
  // The upstreams in three groups (on a country, anycast, not placed); one point per country.
  const groups = $derived(
    worldAtlas.ready
      ? groupUpstreams(w && showUpstreams ? w.markers.filter((m) => !healthFilter || m.health === healthFilter) : [])
      : { countries: [], anycast: [], unplaced: [] },
  );
  const markers = $derived(placed ? placeMarkers(groups, placed.arcs.map((a) => a.cc)) : []);
  const anyUpstreams = $derived(groups.countries.length + groups.anycast.length + groups.unplaced.length > 0);
  let activeCc = $state('');
  // Text on the map keeps the page's type size whatever the width the drawing is scaled to.
  let svgWidth = $state(VIEW_W);
  const k = $derived(VIEW_W / Math.max(svgWidth, 1));
  const settingsHref = href('/settings', HOME_COUNTRY_LINK);
  const why = $derived(raw ? whyUnavailable(raw.reason) : null);
  const onlyUpstreams = $derived(raw ? upstreamsOnly(raw) : false);
  const motion = $derived(!reduced && !userPaused && !hidden);
  const total = $derived(raw ? raw.regions.reduce((a, r) => a + r.count, 0) + raw.unlocated.count : 0);
  const stateText = $derived(off ? 'Turned off on this node' : hidden ? 'Paused: this tab is hidden' : raw ? 'Updating every 5 seconds' : 'Loading');
  const sorted = $derived(w ? [...w.regions].sort((a, b) => b.count - a.count) : []);
  const dots = $derived(w && showCities ? cityDots(w) : []);
  const anyCities = $derived(!!w && w.regions.some((r) => (r.cities ?? []).length > 0));
  const cities = $derived(w ? cityRows(w) : []);
  const owners = $derived(raw?.owners ?? []);
  const drawable = $derived(worldAtlas.ready && !!raw && (raw.available || raw.markers.length > 0));
</script>

<div class="page worldpage">
  <div class="page-head">
    <h1>World view<HelpButton id="world-view" /></h1>
    <div class="row">
      <span class="small muted" data-testid="world-state" role="status">{stateText}</span>
      <a class="pill-link" href={href('/map')} data-testid="to-network-map">Network map</a>
      <div class="seg" role="group" aria-label="View">
        <button type="button" aria-pressed={!tableView} onclick={() => setParams({ view: undefined })} data-testid="view-map">Map</button>
        <button type="button" aria-pressed={tableView} onclick={() => setParams({ view: 'table' })} data-testid="view-table">Table</button>
        <button type="button" aria-pressed={ownersView} onclick={() => setParams({ view: 'owners' })} data-testid="view-owners">Owners</button>
      </div>
      {#if !reduced}
        <button type="button" class="small" aria-pressed={userPaused} onclick={() => (userPaused = !userPaused)} data-testid="pause-motion">{userPaused ? 'Resume motion' : 'Pause motion'}</button>
      {/if}
    </div>
  </div>

  <form class="row filters" onsubmit={(e) => e.preventDefault()} aria-label="World view filters">
    <label class="pill-field">
      Node
      <select value={nodeFilter} onchange={(e) => setParams({ node: e.currentTarget.value || undefined })} data-testid="filter-node">
        <option value="">all</option>
        {#each nodes as n (n)}<option value={n}>{n}</option>{/each}
        {#if nodeFilter && !nodes.includes(nodeFilter)}<option value={nodeFilter}>{nodeFilter}</option>{/if}
      </select>
    </label>
    <label class="pill-field">
      State
      <select value={healthFilter} onchange={(e) => setParams({ health: e.currentTarget.value || undefined })} data-testid="filter-health">
        <option value="">all</option>
        {#each HEALTH_ORDER as h (h)}<option value={h}>{HEALTH_SHORT[h]}</option>{/each}
      </select>
    </label>
    <label class="pill-field">
      <input type="checkbox" checked={showUpstreams} onchange={(e) => setParams({ upstreams: e.currentTarget.checked ? undefined : '0' })} data-testid="layer-upstreams" />
      Upstream locations
    </label>
    {#if anyCities}
      <label class="pill-field">
        <input type="checkbox" checked={showCities} onchange={(e) => setParams({ cities: e.currentTarget.checked ? undefined : '0' })} data-testid="layer-cities" />
        Cities<HelpButton id="world-cities" />
      </label>
    {/if}
    {#if nodeFilter || healthFilter}<button type="button" class="small" onclick={() => setParams({ node: undefined, health: undefined })} data-testid="filter-clear">Clear filters</button>{/if}
  </form>
  <p class="muted small" data-testid="filter-note">
    Answers are counted per node, not per device, so the network, group and device filters of the network map don't apply here.
  </p>

  <ErrorNote {error} />

  {#if raw?.available && !anyCities && !ownersView}
    <p class="muted small" data-testid="cities-note">
      The Cities layer needs the city database<HelpButton id="world-cities" />{#if can('admin')}: <a href={href('/settings', { tab: 'queries' })}>turn it on in Settings, Query handling, GeoIP database</a>{:else}; an admin turns it on in Settings, Query handling, GeoIP database{/if}.
    </p>
  {/if}
  {#if raw?.partial}
    <p class="notice small" data-testid="world-partial" role="status">This node ran out of time looking addresses up (a quarter of a second a request, so that DNS is never slowed), so the countries, cities and owners may be missing some of the busiest answers. The next update tries again.</p>
  {/if}

  {#if off}
    <p class="notice warn" data-testid="map-off">The network map is turned off on this node (<code>[map] enabled = false</code>), so there is nothing to draw.</p>
  {:else if raw && w && placed}
    {#if why}
      <div class="notice {why.code === 'address_not_recorded' ? '' : 'warn'}" data-testid="world-unavailable" data-reason={why.code} role="status">
        <b>{why.title}.</b>
        {why.body}
        {#if why.admin}
          {#if can('admin')}
            <a class="pill-link" href={href('/settings', { tab: 'queries' })} data-testid="world-setting-link">Open the GeoIP setting</a>
          {:else}
            <span data-testid="world-ask-admin">Ask an admin to turn it on in Settings, Query handling, GeoIP database.</span>
          {/if}
        {/if}
      </div>
    {/if}

    {#if drawable}
      <section class="card worldcard" aria-label="World view">
        {#if onlyUpstreams}
          <p class="notice small" data-testid="world-upstream-only">Upstream locations, not where answers point.</p>
        {/if}
        {#if !tableView && !ownersView}
          <div class="worldgrid">
          <figure class="worldfig" role="group" aria-label="World view" aria-describedby="world-summary" data-testid="world-figure" data-motion={motion ? 'on' : 'off'}>
            <figcaption id="world-summary" class="small muted" data-testid="world-summary">{summary(w, placed)} Switch to the table for the same data as text.</figcaption>
            <div class="worldscroll">
              <svg viewBox="0 0 {VIEW_W} {VIEW_H}" class:paused={!motion} class:still={reduced} focusable="false" bind:clientWidth={svgWidth} style:--k={k}>
                <path class="land" d={land} />
                <g class="arcs">
                  {#each placed.arcs as a (a.id)}
                    <path class="track {a.region.health}" d={a.d} data-arc={a.cc} />
                    <path
                      class="pulse {a.region.health}"
                      class:run={a.animated && !reduced}
                      d={a.d}
                      pathLength="100"
                      stroke-width={a.width}
                      stroke-dasharray="{a.pulse.dash} {a.pulse.gap}"
                      style:--period={a.pulse.dash + a.pulse.gap}
                      style:--secs="{a.pulse.seconds}s"
                      style:--delay="{a.pulse.delay}s"
                      data-pulse={a.cc}
                    />
                    {#if reduced}<text class="ratelabel" x={a.mx} y={a.my - 3} text-anchor="middle" data-testid="rate-label">{rate(a.region.qps)}</text>{/if}
                  {/each}
                </g>
                {#if placed.home.set}
                  <g class="home" transform="translate({placed.home.x} {placed.home.y})" data-testid="world-home">
                    <circle r="5" />
                    <text x="-9" y="4" text-anchor="end">{placed.home.label}</text>
                  </g>
                {/if}
                <g class="countries">
                  {#each placed.arcs as a (a.id)}
                    <g class="end {a.region.health}" transform="translate({a.x} {a.y})" data-country={a.cc} data-health={a.region.health} role="img" aria-label="{countryName(a.cc)}: {HEALTH_SHORT[a.region.health]}, {rate(a.region.qps)}">
                      <path class="shape" d={HEALTH_SHAPE[a.region.health]} />
                      <text x="9" y="4" class="cc">{a.cc}</text>
                    </g>
                  {/each}
                  {#each dots as c (c.id)}
                    <circle class="citydot" cx={c.x} cy={c.y} r={c.r} data-city={c.name} data-city-cc={c.cc} role="img" aria-label="{c.name}, {countryName(c.cc)}: {num(c.weighted)} lookups" />
                  {/each}
                  {#each markers as m (m.id)}
                    <!-- One point per country: the count here, the names in the list beside the map. -->
                    <g
                      class="marker {m.health}"
                      class:active={activeCc === m.cc}
                      transform="translate({m.x} {m.y})"
                      data-marker={m.cc}
                      data-count={m.count}
                      role="img"
                      aria-label="{m.count} {m.count === 1 ? 'upstream' : 'upstreams'} in {countryName(m.cc)}, worst state {HEALTH_SHORT[m.health]}: {m.names.join(', ')}"
                      onmouseenter={() => (activeCc = m.cc)}
                      onmouseleave={() => (activeCc = '')}
                    >
                      <path class="diamond" d="M0 -6L6 0L0 6L-6 0z" />
                      <text x="-9" y="4" text-anchor="end" class="mk" data-testid="marker-label">{m.cc}{m.count > 1 ? ` ×${m.count}` : ''}</text>
                    </g>
                  {/each}
                </g>
              </svg>
            </div>
          </figure>
          <aside class="side" aria-label="Upstreams and your network" data-testid="world-side">
            <section class="sidegroup" data-testid="world-home-item" aria-labelledby="side-home">
              <h2 id="side-home">Your network</h2>
              {#if placed.home.set}
                <p class="small muted">Arcs start in {placed.home.label.replace(' (home)', '')}.</p>
              {:else}
                <p class="small muted" data-testid="world-home-note">No home country is set, so it is not drawn on the map; the arcs come in from the bottom edge.</p>
                {#if can('admin')}
                  <a class="pill-link" href={settingsHref} data-testid="world-set-location">Set your home country</a>
                {:else}
                  <p class="small muted" data-testid="world-ask-admin-location">An admin can set it in Settings, Query handling, GeoIP database, Home country.</p>
                {/if}
              {/if}
            </section>
            {#if groups.countries.length}
              <section class="sidegroup" data-testid="world-group-countries" aria-labelledby="side-countries">
                <h2 id="side-countries">On a country ({groups.countries.reduce((n, c) => n + c.items.length, 0)})</h2>
                <ul class="plain">
                  {#each groups.countries as c (c.cc)}
                    <li data-country-row={c.cc} class:active={activeCc === c.cc}>
                      <button type="button" class="rowbtn" aria-pressed={activeCc === c.cc} onclick={() => (activeCc = activeCc === c.cc ? '' : c.cc)}>
                        {countryName(c.cc)} <span class="muted">({c.items.length})</span>
                      </button>
                      <ul class="plain names">
                        {#each c.items as m (m.name)}
                          <li data-upstream-row={m.name}>{m.name} <span class="muted">{rate(m.qps)}, {HEALTH_WORDS[m.health]}</span></li>
                        {/each}
                      </ul>
                    </li>
                  {/each}
                </ul>
              </section>
            {/if}
            {#if groups.anycast.length}
              <section class="sidegroup" data-testid="world-group-anycast" aria-labelledby="side-anycast">
                <h2 id="side-anycast">Anycast (no single location) ({groups.anycast.length})</h2>
                <ul class="plain">
                  {#each groups.anycast as m (m.name)}
                    <li data-anycast-row={m.name}>{m.name} <span class="muted">{rate(m.qps)}, {HEALTH_WORDS[m.health]}</span></li>
                  {/each}
                </ul>
              </section>
            {/if}
            {#if groups.unplaced.length}
              <section class="sidegroup" data-testid="world-group-unplaced" aria-labelledby="side-unplaced">
                <h2 id="side-unplaced">Not placed ({groups.unplaced.length})</h2>
                <ul class="plain">
                  {#each groups.unplaced as u (u.marker.name)}
                    <li data-unplaced-row={u.marker.name}>{u.marker.name} <span class="muted">{rate(u.marker.qps)}, {HEALTH_WORDS[u.marker.health]}. {u.why}.</span></li>
                  {/each}
                </ul>
              </section>
            {/if}
            {#if !anyUpstreams}
              <p class="small muted">No upstreams to list.</p>
            {/if}
          </aside>
          </div>
        {:else if tableView}
          <div data-testid="world-table">
            <h2 class="tabletitle">Where answers point</h2>
            <div class="tablewrap">
              <table aria-label="Countries">
                <thead><tr><th scope="col">Country</th><th scope="col" class="num">Per second</th><th scope="col" class="num">Lookups</th><th scope="col" class="num">Slow</th><th scope="col">State</th></tr></thead>
                <tbody>
                  {#each sorted as r (r.cc)}
                    <tr data-region-row={r.cc}>
                      <td>{countryName(r.cc)} <span class="muted">({r.cc})</span></td><td class="num">{rate(r.qps)}</td><td class="num">{num(r.count)}</td><td class="num">{pct(r.slowPct, 0)}</td>
                      <td>{HEALTH_WORDS[r.health]}</td>
                    </tr>
                  {:else}
                    <tr><td colspan="5" class="muted">No answers are placed.</td></tr>
                  {/each}
                </tbody>
              </table>
            </div>
            {#if cities.length}
              <h2 class="tabletitle">Cities<HelpButton id="world-cities" /></h2>
              <div class="tablewrap">
                <table aria-label="Cities">
                  <thead><tr><th scope="col">City</th><th scope="col">Country</th><th scope="col" class="num">Lookups</th></tr></thead>
                  <tbody>
                    {#each cities as r (r.cc + ':' + r.city.name)}
                      <tr data-city-row={r.city.name}><td>{r.city.name}</td><td>{countryName(r.cc)} <span class="muted">({r.cc})</span></td><td class="num">{num(r.city.weighted)}</td></tr>
                    {/each}
                  </tbody>
                </table>
              </div>
            {/if}
            {#if w.markers.length}
              <h2 class="tabletitle">Upstream locations</h2>
              <div class="tablewrap">
                <table aria-label="Upstream locations">
                  <thead><tr><th scope="col">Upstream</th><th scope="col">Country</th><th scope="col" class="num">Per second</th><th scope="col">State</th></tr></thead>
                  <tbody>
                    {#each w.markers as m (m.name)}
                      <tr data-marker-row={m.name}><td>{m.name}</td><td>{m.anycast ? 'Anycast (no single location)' : m.cc && m.cc !== 'ZZ' ? countryName(m.cc) : `Not placed: ${(UNPLACED_WORDS[m.unplaced ?? 'no_country'] ?? 'no place').toLowerCase()}`}</td><td class="num">{rate(m.qps)}</td><td>{HEALTH_WORDS[m.health]}</td></tr>
                    {/each}
                  </tbody>
                </table>
              </div>
            {/if}
          </div>
        {:else}
          <div data-testid="world-owners">
            <h2 class="tabletitle">Who owns the networks answers point at<HelpButton id="world-owners" /></h2>
            {#if owners.length}
              <div class="tablewrap">
                <table aria-label="Network owners">
                  <thead><tr><th scope="col">AS number</th><th scope="col">Owner</th><th scope="col" class="num">Lookups</th><th scope="col" class="num">Slow</th></tr></thead>
                  <tbody>
                    {#each owners as o (o.asn + ':' + o.name)}
                      <tr data-owner-row={o.asn}><td class="mono">AS{o.asn}</td><td>{o.name}</td><td class="num">{num(o.weighted)}</td><td class="num">{pct(o.weighted > 0 ? (o.slow * 100) / o.weighted : 0, 0)}</td></tr>
                    {/each}
                  </tbody>
                </table>
              </div>
            {:else}
              <p class="muted small" data-testid="owners-empty">
                No owners are listed: the network owner database is not on, or has no entry for the networks answers pointed at in this window.
                {#if can('admin')}<a href={href('/settings', { tab: 'queries' })}>Open the GeoIP databases</a>{:else}An admin turns it on in Settings, Query handling, GeoIP database.{/if}
              </p>
            {/if}
          </div>
        {/if}
        <p class="legend small muted" aria-label="Legend">
          {#each HEALTH_ORDER as h (h)}
            <span class="lg {h}"><svg width="16" height="16" viewBox="-9 -9 18 18" aria-hidden="true"><path d={HEALTH_SHAPE[h]} /></svg>{HEALTH_SHORT[h]}</span>
          {/each}
          <span class="lg marker-lg"><svg width="16" height="16" viewBox="-9 -9 18 18" aria-hidden="true"><path d="M0 -6L6 0L0 6L-6 0z" /></svg>Upstream</span>
          <span>Wider, denser pulses mean more lookups a second; a region's colour comes from the share of slow answers. {Math.round(raw.windowSecs)}-second window.</span>
        </p>
        <p class="small" data-testid="world-unlocated">
          <b>{num(raw.unlocated.count)}</b>{total > 0 ? ` of ${num(total)}` : ''} lookups have no location: failed, blocked and local answers, answers at privacy level 3, and addresses with no country.        </p>
        {#if placed.unplaced.length}
          <p class="small muted" data-testid="world-unplaced">Not drawn (no point for the code): {placed.unplaced.map((r) => r.cc).join(', ')}. They are in the table.</p>
        {/if}
      </section>
    {/if}
    <p class="small muted attribution" data-testid="world-attribution">
      IP geolocation by <a href="https://db-ip.com" target="_blank" rel="noopener noreferrer">DB-IP.com</a>, under
      <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noopener noreferrer">CC BY 4.0</a>.
      Country accuracy is a database's: good for a picture, not for compliance.
    </p>
  {:else if !error}
    <p class="empty" data-testid="world-loading">Loading the world view…</p>
  {/if}
</div>

<style>
  .filters {
    gap: 10px;
  }
  .worldscroll {
    overflow-x: auto;
    padding-bottom: 4px;
  }
  .worldfig {
    margin: 0;
    min-width: 0;
  }
  .worldgrid {
    display: grid;
    gap: var(--gap, 16px);
    grid-template-columns: minmax(0, 1fr);
    align-items: start;
  }
  @media (min-width: 1100px) {
    .worldgrid {
      grid-template-columns: minmax(0, 1fr) 300px;
    }
  }
  .side {
    min-width: 0;
    border-top: 1px solid var(--surface-2);
    padding-top: 8px;
  }
  @media (min-width: 1100px) {
    .side {
      border-top: 0;
      border-inline-start: 1px solid var(--border);
      padding: 0 0 0 14px;
    }
  }
  .sidegroup {
    margin-bottom: 14px;
  }
  .sidegroup h2 {
    font-size: 14px;
    margin: 0 0 6px;
  }
  .plain {
    list-style: none;
    margin: 0;
    padding: 0;
    font-size: 13px;
    overflow-wrap: anywhere;
  }
  .plain > li {
    padding: 3px 0;
  }
  .plain > li.active {
    background: var(--surface-2);
  }
  .names {
    padding-left: 14px;
  }
  .rowbtn {
    font: inherit;
    font-weight: 600;
    background: none;
    border: 0;
    padding: 2px 4px;
    margin-left: -4px;
    color: var(--text);
    cursor: pointer;
    text-align: left;
  }
  .worldfig figcaption {
    margin-bottom: 6px;
  }
  svg {
    display: block;
    width: 100%;
    min-width: 640px;
    height: auto;
  }
  .land {
    fill: var(--surface-2);
    stroke: none;
  }
  .track {
    fill: none;
    stroke: var(--border);
    stroke-width: 1.2;
  }
  .pulse {
    fill: none;
    stroke-linecap: round;
    opacity: 0.95;
  }
  .pulse.green {
    stroke: var(--ok);
  }
  .pulse.yellow {
    stroke: var(--warn);
  }
  .pulse.red {
    stroke: var(--bad);
  }
  .pulse.idle {
    stroke: var(--muted);
  }
  .pulse.run {
    animation: worldflow var(--secs) linear infinite;
    animation-delay: var(--delay);
  }
  .paused .pulse.run {
    animation-play-state: paused;
  }
  @keyframes worldflow {
    from {
      stroke-dashoffset: 0;
    }
    to {
      stroke-dashoffset: calc(var(--period) * -1);
    }
  }
  /* Reduced motion: nothing moves, whatever the script thinks. */
  @media (prefers-reduced-motion: reduce) {
    .pulse.run {
      animation: none;
    }
  }
  /* The drawing is scaled to the page's width; --k undoes that for text, so a label is the page's
     label size (not a size that grows with the window) and its halo keeps the same width. */
  .ratelabel {
    font-size: calc(var(--type-label-size) * var(--k, 1));
    fill: var(--text);
    paint-order: stroke;
    stroke: var(--surface);
    stroke-width: calc(3px * var(--k, 1));
  }
  .home circle {
    fill: var(--surface);
    stroke: var(--text);
    stroke-width: 2;
  }
  .home text,
  .cc,
  .mk {
    font-size: calc(var(--type-label-size) * var(--k, 1));
    font-weight: 600;
    fill: var(--text);
    paint-order: stroke;
    stroke: var(--surface);
    stroke-width: calc(3px * var(--k, 1));
  }
  .marker.active .diamond {
    stroke-width: 3;
  }
  .mk {
    font-weight: 500;
  }
  .shape,
  .diamond {
    fill: var(--surface);
    stroke-width: 1.8;
    stroke-linecap: round;
    stroke-linejoin: round;
  }
  .end.green .shape,
  .marker.green .diamond {
    stroke: var(--ok-strong);
  }
  .end.yellow .shape,
  .marker.yellow .diamond {
    stroke: var(--warn-strong);
  }
  .end.red .shape,
  .marker.red .diamond {
    stroke: var(--bad-strong);
  }
  .citydot {
    fill: var(--brand-sky-soft, var(--surface));
    stroke: var(--accent);
    stroke-width: 1.4;
    opacity: 0.9;
  }
  .end.idle .shape,
  .marker.idle .diamond {
    stroke: var(--muted);
  }
  .legend {
    display: flex;
    flex-wrap: wrap;
    gap: 6px 14px;
    align-items: center;
    margin: 10px 0 0;
  }
  .lg {
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }
  .lg path {
    fill: none;
    stroke-width: 1.8;
    stroke-linecap: round;
    stroke-linejoin: round;
    stroke: currentColor;
  }
  .lg svg {
    min-width: 0;
  }
  .lg.green {
    color: var(--ok-strong);
  }
  .lg.yellow {
    color: var(--warn-strong);
  }
  .lg.red {
    color: var(--bad-strong);
  }
  .lg.idle,
  .lg.marker-lg {
    color: var(--muted);
  }
  .tabletitle {
    font-size: 14px;
    margin: 4px 0 8px;
  }
  .tablewrap {
    overflow-x: auto;
    margin-bottom: 14px;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
    min-width: 0;
  }
  th,
  td {
    text-align: left;
    padding: 5px 8px;
    border-bottom: 1px solid var(--surface-2);
  }
  .num {
    text-align: right;
    font-variant-numeric: tabular-nums;
  }
  .attribution {
    margin: 12px 0 0;
  }
</style>
