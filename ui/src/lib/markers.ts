// REQ: OBS-033 (GitHub issue #39) — which change markers a time chart draws.
import type uPlot from 'uplot';
import type { Marker } from './annotations.svelte';
import { clock } from './format';

/**
 * How far ahead of this browser's clock a marker may be and still be drawn: the server stamps a
 * change or a note with its own clock, and the two can differ by a little.
 */
export const CLOCK_SKEW_S = 60;

/**
 * The markers a chart draws: those from the chart's start to the end of its data, or to now when
 * that is later.
 *
 * A chart's data ends at its last bucket, which is only as new as the last load. A change made
 * since (a note saved just after the minute turned) has no bucket yet, and used to be left off until
 * the next poll, up to 15 seconds later, so a saved note looked unsaved. The chart's window runs to
 * now, so such a marker belongs on it at once: the caller draws it at the right edge.
 *
 * `nowS` is the end of the chart's window in Unix seconds. Every chart that takes markers ends
 * now (the dashboard's ranges, the Cache page's last hour, the budget burn-down), so that is
 * `Date.now() / 1000`; a chart that ended in the past would pass its own end.
 */
export function visibleMarkers<T extends { time: number }>(markers: T[], from: number, dataEnd: number, nowS: number): T[] {
  const to = Math.max(dataEnd, nowS + CLOCK_SKEW_S);
  return markers.filter((m) => m.time >= from && m.time < to);
}

export interface PlacedMarker {
  k: number;
  x: number;
  marks: Marker[];
}

export interface PlotBox {
  left: number;
  top: number;
  width: number;
  height: number;
}

const MAX_SINGLE = 40;

/** Places change markers over a uPlot canvas, grouping within 8 px when more than 40 are in view. */
export function placePlotMarkers(
  u: uPlot,
  wrap: HTMLDivElement | undefined,
  markers: Marker[],
  dataEnd: number,
): { box?: PlotBox; placed: PlacedMarker[] } {
  const min = u.scales.x.min;
  const max = u.scales.x.max;
  if (!wrap || min == null || max == null || markers.length === 0) return { placed: [] };
  const o = u.over.getBoundingClientRect();
  const w = wrap.getBoundingClientRect();
  const box = { left: o.left - w.left, top: o.top - w.top, width: o.width, height: o.height };
  const shown = visibleMarkers(markers, min, dataEnd, Date.now() / 1000);
  const col = shown.length > MAX_SINGLE ? 8 : 1;
  const cols = new Map<number, PlacedMarker>();
  for (const m of shown) {
    const x = Math.min(u.valToPos(Math.min(m.time, max), 'x'), o.width - 1);
    const k = Math.round(x / col);
    const c = cols.get(k);
    if (c) c.marks.push(m);
    else cols.set(k, { k, x: Math.round(x), marks: [m] });
  }
  return { box, placed: [...cols.values()].sort((a, b) => a.x - b.x) };
}

export const markLabel = (marks: Marker[]) =>
  marks.map((m) => `${clock(m.time)}: ${m.summary}${m.actor ? ` (${m.actor})` : ''}`).join('; ');

export function openMark(marks: Marker[]) {
  const h = marks.find((m) => m.href)?.href;
  if (h) location.hash = h;
}

export const markersInRange = (markers: Marker[], times: number[]) =>
  times.length ? markers.filter((m) => m.time >= times[0] && m.time <= times[times.length - 1] + 3600) : [];
