<script lang="ts">
  // Time-series chart (uPlot) with a table view: every chart has one (`spec/07` §3).
  import uPlot from 'uplot';
  import 'uplot/dist/uPlot.min.css';
  import { onDestroy, untrack } from 'svelte';
  import { clock, num } from '../format';
  import type { Marker } from '../annotations.svelte';
  import { markLabel, markersInRange, openMark, placePlotMarkers, type PlacedMarker } from '../markers';
  import { cssColor as color, watchTheme } from '../theme';

  export interface Series {
    label: string;
    /** A CSS variable name (`--s-blocked`) or a color. */
    color: string;
    values: number[];
    /** The legend's figure when not hovering. Left out: the sum of the values (counts). A percentage
     *  cannot be summed: give the figure worked out from the counts underneath, or null for none. */
    overall?: number | null;
  }

  let {
    title,
    times,
    series,
    stacked = false,
    bars = false,
    height = 220,
    seconds = false,
    format = num,
    markers = [],
    overallLabel = 'total',
  }: {
    title: string;
    /** Unix seconds. */
    times: number[];
    series: Series[];
    stacked?: boolean;
    /** T6.8 — rounded bars instead of lines (counts per bucket). */
    bars?: boolean;
    height?: number;
    seconds?: boolean;
    format?: (n: number) => string;
    /** REQ: OBS-033 — change markers: a thin line each, hover for what and who. */
    markers?: Marker[];
    /** The time column's text when the cursor is off the plot (the legend then shows each series'
     *  `overall`, or its sum): 'total' for counts, what the figures cover when they are not sums. */
    overallLabel?: string;
  } = $props();

  let wrap = $state<HTMLDivElement | undefined>();
  let placed = $state<PlacedMarker[]>([]);
  let box = $state({ left: 0, top: 0, width: 0, height: 0 });
  let tip = $state<{ x: number; marks: Marker[] } | null>(null);

  function place(u: uPlot) {
    const max = u.scales.x.max ?? 0;
    const step = times.length > 1 ? times[times.length - 1] - times[times.length - 2] : 60;
    const r = placePlotMarkers(u, wrap, markers, max + step);
    if (r.box) box = r.box;
    placed = r.placed;
  }

  const inRange = $derived(markersInRange(markers, times));

  // T6.8 — smooth lines, and rounded bars drawn over each other at the same time (later series
  // on top: use it where each series is a part of the one before, like failures of queries).
  const spline = uPlot.paths.spline?.();
  const roundBars = uPlot.paths.bars?.({ size: [0.65, 18], radius: 0.3 });

  let el = $state<HTMLDivElement | undefined>();
  let width = $state(0);
  let showTable = $state(false);
  let plot: uPlot | undefined;
  let themeTick = $state(0);

  // The legend's values change on hover ("total" becomes a time, the range's sums one bucket's
  // counts). Its items wrap, so on a narrow card a shorter or longer value moved items to
  // another line and pushed the plot up or down under the cursor. Each value keeps room for
  // its longest text instead (`ch` wide, tabular digits): the time's longest form, the
  // series' total; one that's longer still (another `format`) makes room once.
  const overallText = (s: Series) =>
    s.overall !== undefined ? (s.overall === null ? '–' : format(s.overall)) : format(s.values.reduce((a, v) => a + (v ?? 0), 0));
  let legendChars: number[] = [];
  function holdLegend(u: uPlot, init = false) {
    u.root.querySelectorAll<HTMLElement>('.u-legend .u-value').forEach((v, i) => {
      const want = Math.max(legendChars[i] ?? 0, v.textContent?.length ?? 0);
      if (init || want > (legendChars[i] ?? 0)) {
        legendChars[i] = want;
        v.style.minWidth = `${want}ch`;
      }
    });
  }

  const stopTheme = watchTheme(() => themeTick++);

  function build() {
    plot?.destroy();
    plot = undefined;
    if (!el || width < 50 || showTable) return;
    const muted = color('--muted');
    const grid = color('--surface-2');
    // Stacked: plot running sums, drawn top band first so lower bands paint over it.
    let ys = series.map((s) => s.values);
    let order = series.map((_, i) => i);
    // A flat, translucent fill: the brand has no gradients (T33.6).
    const fade = (c: string) => c + '73';
    if (stacked) {
      const acc = new Array(times.length).fill(0);
      ys = series.map((s) => s.values.map((v, i) => (acc[i] += v ?? 0)));
      order = order.reverse();
    }
    // A two-digit hour is the time's longest form in either clock; one spare `ch` for AM/PM's
    // wide letters.
    const late = new Date();
    late.setHours(22, 22, 22, 0);
    // In legend order (after the stacked reverse).
    legendChars = [
      Math.max('total'.length, clock(Math.floor(late.getTime() / 1000), true).length + 1),
      ...order.map((i) => overallText(series[i]).length),
    ];
    const opts: uPlot.Options = {
      width,
      height,
      padding: [8, 8, 0, 0],
      cursor: { points: { show: false } },
      // Placing the markers reads them: untracked, so new markers don't rebuild the plot.
      hooks: { draw: [(u: uPlot) => untrack(() => place(u))], setLegend: [(u: uPlot) => holdLegend(u)] },
      legend: {
        show: true,
        live: true,
        // Solid dots in the series color (fills can be gradients, which a marker can't show).
        markers: { width: 0, fill: (_u: uPlot, si: number) => (si > 0 ? color(series[order[si - 1]]?.color ?? '--muted') : 'transparent') },
      },
      scales: { x: { time: true } },
      axes: [
        {
          stroke: muted,
          grid: { stroke: grid, width: 1 },
          ticks: { show: false },
          // Room for "12:34 PM" so labels never run together.
          space: 80,
          // Over two days: label with the date.
          values: (_u, vals) =>
            vals.map((v) =>
              times.length > 1 && times[times.length - 1] - times[0] > 172_800
                ? new Date(v * 1000).toLocaleDateString([], { month: 'short', day: 'numeric' })
                : clock(v, seconds && times[times.length - 1] - times[0] < 180),
            ),
        },
        {
          stroke: muted,
          grid: { stroke: grid, width: 1 },
          ticks: { show: false },
          size: 52,
          values: (_u, vals) => vals.map((v) => format(v)),
        },
      ],
      series: [
        { value: (_u, v) => (v == null ? overallLabel : clock(v, true)) },
        ...order.map((i) => {
          const c = color(series[i].color);
          return {
            label: series[i].label,
            stroke: c,
            width: bars ? 0 : 2,
            fill: bars ? c : stacked ? fade(c) : undefined,
            // Stacked bands keep straight edges so they meet exactly.
            paths: bars ? roundBars : stacked ? undefined : spline,
            points: { show: !bars && times.length < 3 },
            value: (_u: uPlot, _v: number | null, _si: number, idx: number | null) =>
              // Not hovering: the series' `overall` figure, else the total over the shown range.
              idx == null ? overallText(series[i]) : format(series[i].values[idx] ?? 0),
          } satisfies uPlot.Series;
        }),
      ],
    };
    plot = new uPlot(opts, [times, ...order.map((i) => ys[i])], el);
    holdLegend(plot, true);
  }

  $effect(() => {
    // Rebuild on data, size, theme, or view changes.
    void [times, series, width, themeTick, showTable, stacked];
    build();
  });
  // New markers move only the overlay, not the plot.
  $effect(() => {
    void markers;
    if (plot) place(plot);
    else placed = [];
  });

  onDestroy(() => {
    plot?.destroy();
    stopTheme();
  });
</script>

<section class="card chart">
  <div class="card-head">
    <h2>{title}</h2>
    <button class="link small" onclick={() => (showTable = !showTable)} aria-pressed={showTable}>
      {showTable ? 'Chart' : 'Table'}
    </button>
  </div>
  {#if times.length === 0}
    <p class="empty">No data yet.</p>
  {:else if showTable}
    <div class="table-wrap table-view">
      <table>
        <thead>
          <tr>
            <th>Time</th>
            {#each series as s (s.label)}<th class="num">{s.label}</th>{/each}
          </tr>
        </thead>
        <tbody>
          {#each times as t, i (t)}
            <tr>
              <td>{clock(t, seconds)}</td>
              {#each series as s (s.label)}<td class="num">{format(s.values[i] ?? 0)}</td>{/each}
            </tr>
          {/each}
        </tbody>
      </table>
      {#if inRange.length}
        <!-- REQ: OBS-033 — the markers in this range, as rows. -->
        <table class="compact changes-table">
          <thead><tr><th>Changed</th><th>What</th></tr></thead>
          <tbody>
            {#each inRange as m, i (i)}
              <tr><td>{clock(m.time)}</td><td>{m.summary}{#if m.actor} · {m.actor}{/if}{#if m.nodes.length} · {m.nodes.join(', ')}{/if}</td></tr>
            {/each}
          </tbody>
        </table>
      {/if}
    </div>
  {/if}
  <div class="plot" bind:this={wrap} bind:clientWidth={width} hidden={showTable || times.length === 0}>
    <div bind:this={el}></div>
    {#if placed.length}
      <div
        class="mk-layer"
        data-testid="chart-markers"
        style:left={`${box.left}px`}
        style:top={`${box.top}px`}
        style:width={`${box.width}px`}
        style:height={`${box.height}px`}
      >
        {#each placed as p (p.k)}
          <button
            type="button"
            class="mk"
            class:note={p.marks.every((m) => m.kind === 'note')}
            data-kind={p.marks[0].kind}
            style:left={`${p.x}px`}
            aria-label={markLabel(p.marks)}
            onmouseenter={() => (tip = p)}
            onmouseleave={() => (tip = null)}
            onfocus={() => (tip = p)}
            onblur={() => (tip = null)}
            onclick={() => openMark(p.marks)}
          >
            {#if p.marks.length > 1}<span class="mk-count">×{p.marks.length}</span>{/if}
          </button>
        {/each}
        {#if tip}
          <div class="mk-tip" role="tooltip" data-testid="marker-tip" style:left={`${Math.max(0, Math.min(tip.x + 8, box.width - 240))}px`}>
            {#each tip.marks.slice(0, 5) as m, i (i)}
              <div>
                <span class="muted">{clock(m.time)}</span>
                {m.summary}
                {#if m.actor}<span class="muted"> · {m.actor}</span>{/if}
                {#if m.nodes.length}<span class="muted"> · {m.nodes.join(', ')}</span>{/if}
              </div>
            {/each}
            {#if tip.marks.length > 5}<div class="muted">and {tip.marks.length - 5} more</div>{/if}
          </div>
        {/if}
      </div>
    {/if}
  </div>
</section>

<style>
  .plot {
    width: 100%;
    min-height: 40px;
    position: relative;
  }
  /* REQ: OBS-033 — change markers. The layer lets the plot's own hover through. */
  .mk-layer {
    position: absolute;
    pointer-events: none;
  }
  .mk {
    position: absolute;
    top: 0;
    bottom: 0;
    width: 9px;
    margin-left: -4px;
    padding: 0;
    border: 0;
    background: none;
    cursor: pointer;
    pointer-events: auto;
  }
  .mk::before {
    content: '';
    position: absolute;
    left: 4px;
    top: 0;
    bottom: 0;
    width: 1px;
    background: var(--mk-ink);
    opacity: 0.7;
  }
  /* The kind's glyph, just above the x axis: a diamond; a note is a dot in its own colour. */
  .mk::after {
    content: '';
    position: absolute;
    left: 1px;
    bottom: 1px;
    width: 7px;
    height: 7px;
    background: var(--mk-ink);
    transform: rotate(45deg);
  }
  .mk.note::before {
    background: var(--mk-note);
  }
  .mk.note::after {
    background: var(--mk-note);
    border-radius: 50%;
    transform: none;
  }
  .mk:hover::before,
  .mk:focus-visible::before {
    opacity: 1;
    width: 2px;
  }
  .mk-count {
    position: absolute;
    top: 0;
    left: 6px;
    font-size: 12px;
    line-height: 1;
    padding: 1px 3px;
    border-radius: var(--radius-sm);
    background: var(--surface-2);
    color: var(--text);
    white-space: nowrap;
  }
  .mk-tip {
    position: absolute;
    top: 4px;
    z-index: 2;
    max-width: 240px;
    padding: 6px 8px;
    border-radius: var(--radius-sm);
    background: var(--surface);
    border: 1px solid var(--border);
    box-shadow: var(--shadow);
    font-size: 12px;
    pointer-events: none;
  }
  .changes-table {
    margin-top: 12px;
  }
  .table-view {
    max-height: 320px;
    overflow-y: auto;
  }
  .chart :global(.u-legend) {
    font-size: 12px;
    color: var(--muted);
  }
  /* The legend is a table; keep it out of the data-table header style. */
  .chart :global(.u-legend th),
  .chart :global(.u-legend td) {
    padding: 2px 6px;
    border: 0;
    text-transform: none;
    letter-spacing: normal;
    font-size: 12px;
    background: none;
  }
  /* T6.8 — a dot legend above the plot. */
  .chart :global(.uplot) {
    display: flex;
    flex-direction: column;
  }
  .chart :global(.u-legend) {
    order: -1;
    margin: 0 0 6px;
    text-align: left;
  }
  /* The legend's values keep their width on hover (`holdLegend`): `ch` counts the text only. */
  .chart :global(.u-legend .u-value) {
    box-sizing: content-box;
    font-variant-numeric: tabular-nums;
  }
  .chart :global(.u-legend .u-marker) {
    width: 9px;
    height: 9px;
    border-radius: 50%;
    border: 0 !important;
    margin-right: 6px;
  }
</style>
