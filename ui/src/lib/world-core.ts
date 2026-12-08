// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: OBS-902 (T26.5, ADR-958 section 8, ADR-1020 amendment) — pure world-view geometry and
// country placement, decoupled from the baked static atlas so the UI fetches `/world/data.json`
// lazily outside `ui/dist` while Node tests (`7-world.spec.ts`) still populate it synchronously.
import type { S } from './api';
import { pulse, type Health, type Pulse } from './map';

export const GRID = { w: 180, h: 70, step: 2.0, lonMin: -180.0, latMax: 84.0 } as const;

export type World = S['MapWorld'];
export type Region = S['WorldRegion'];
export type Marker = S['WorldMarker'];
export type City = S['WorldCity'];
export type Owner = S['WorldOwner'];

/** Pixels a grid cell takes in the drawing. */
export const CELL = 4;
export const MAP_W = GRID.w * CELL;
export const MAP_H = GRID.h * CELL;
/** Room under the map for the "Your network" marker, and above it for the arcs' tops. */
export const PAD_TOP = 36;
export const PAD_BOTTOM = 44;
export const VIEW_W = MAP_W;
export const VIEW_H = PAD_TOP + MAP_H + PAD_BOTTOM;

/** The one place arcs start from when no home country is set. */
export const HOME_POINT = { x: MAP_W / 2, y: PAD_TOP + MAP_H + 24 };

interface Country {
  cc: string;
  name: string;
  lon: number;
  lat: number;
}

let landMaskData = '';
let countryRawData = '';
let table: Map<string, Country> | null = null;

/** Populates the static land mask and country table (called synchronously by `world.ts` or lazily by `world-atlas.svelte.ts`). */
export function setWorldData(landMask: string, countryData: string): void {
  landMaskData = landMask;
  countryRawData = countryData;
  table = null;
}

function countries(): Map<string, Country> {
  if (!table) {
    table = new Map();
    if (countryRawData) {
      for (const row of countryRawData.split(';')) {
        const [cc, name, lon, lat] = row.split('|');
        if (cc) table.set(cc, { cc, name, lon: Number(lon), lat: Number(lat) });
      }
    }
  }
  return table;
}

/** A country's name, or its code when the table doesn't know it. */
export function countryName(cc: string): string {
  return countries().get(cc.toUpperCase())?.name ?? cc.toUpperCase();
}

/** Where a country is drawn (its centre), or null when the table has no point for it. */
export function countryPoint(cc: string): { x: number; y: number } | null {
  const c = countries().get(cc.toUpperCase());
  return c ? project(c.lon, c.lat) : null;
}

export function project(lon: number, lat: number): { x: number; y: number } {
  const x = ((lon - GRID.lonMin) / GRID.step) * CELL;
  const y = PAD_TOP + ((GRID.latMax - lat) / GRID.step) * CELL;
  return { x: Math.round(x * 10) / 10, y: Math.round(y * 10) / 10 };
}

/** The land as one path of small squares (one DOM node, whatever the grid's size). */
export function landPath(): string {
  if (!landMaskData) return '';
  const bytes = Uint8Array.from(atob(landMaskData), (c) => c.charCodeAt(0));
  const out: string[] = [];
  const d = CELL - 1.2;
  for (let r = 0; r < GRID.h; r++) {
    for (let c = 0; c < GRID.w; c++) {
      const i = r * GRID.w + c;
      if ((bytes[i >> 3] >> (i & 7)) & 1) out.push(`M${c * CELL + 0.6} ${PAD_TOP + r * CELL + 0.6}h${d}v${d}h-${d}z`);
    }
  }
  return out.join('');
}

export interface Arc {
  id: string;
  cc: string;
  region: Region;
  d: string;
  /** Where the arc ends: the shape and the label sit here. */
  x: number;
  y: number;
  /** Mid-point, for the rate label when nothing moves. */
  mx: number;
  my: number;
  width: number;
  pulse: Pulse;
  animated: boolean;
}

export interface Placed {
  arcs: Arc[];
  /** Regions the table has no point for (drawn in the table only). */
  unplaced: Region[];
  /**
   * Where arcs start. `set` is true when a home country gives it a place on the map; without one
   * the arcs come in from the bottom edge and "Your network" is not drawn (it is in the side list).
   */
  home: { x: number; y: number; label: string; set: boolean };
}

/** A curve that rises between two points: the longer the way, the higher it goes. */
export function arcPath(x0: number, y0: number, x1: number, y1: number): { d: string; mx: number; my: number } {
  const dist = Math.hypot(x1 - x0, y1 - y0);
  const cx = (x0 + x1) / 2;
  const cy = Math.max(-PAD_TOP + 8, (y0 + y1) / 2 - dist * 0.3);
  // The curve's mid-point (t = 0.5 of a quadratic) is a quarter of the way to the control point.
  const mx = 0.25 * x0 + 0.5 * cx + 0.25 * x1;
  const my = 0.25 * y0 + 0.5 * cy + 0.25 * y1;
  const r = (n: number) => Math.round(n * 10) / 10;
  return { d: `M${r(x0)} ${r(y0)}Q${r(cx)} ${r(cy)} ${r(x1)} ${r(y1)}`, mx: r(mx), my: r(my) };
}

/** The arcs from the network (or the home country) to each country answers point at. */
export function place(w: World, opts: { maxAnimated: number }): Placed {
  const home = w.homeCountry ? countryPoint(w.homeCountry) : null;
  const start = home ?? HOME_POINT;
  const label = home ? `${countryName(w.homeCountry ?? '')} (home)` : 'Your network';
  const arcs: Arc[] = [];
  const unplaced: Region[] = [];
  let n = 0;
  for (const region of w.regions) {
    const p = countryPoint(region.cc);
    if (!p) {
      unplaced.push(region);
      continue;
    }
    // Answers that stay in the home country: a short loop above it, so they are seen.
    const same = home !== null && Math.hypot(p.x - start.x, p.y - start.y) < 6;
    const geo = same ? arcPath(start.x - 10, start.y, start.x + 10, start.y) : arcPath(start.x, start.y, p.x, p.y);
    const id = `arc:${region.cc}`;
    arcs.push({
      id,
      cc: region.cc,
      region,
      d: geo.d,
      x: p.x,
      y: p.y,
      mx: geo.mx,
      my: geo.my,
      width: Math.min(6, Math.round((1 + Math.log10(1 + region.qps) * 2.2) * 100) / 100),
      pulse: pulse(region.qps, id),
      animated: n++ < opts.maxAnimated,
    });
  }
  return { arcs, unplaced, home: { x: start.x, y: start.y, label, set: home !== null } };
}

/** One city of the world view as a dot on the map. */
export interface CityDot {
  id: string;
  cc: string;
  name: string;
  x: number;
  y: number;
  /** Bigger for more lookups, between 2 and 5 pixels. */
  r: number;
  weighted: number;
}

/**
 * REQ: OBS-902 (T26.12) - the dots of the Cities layer: every city a region lists, at its
 * coordinates, sized by its share of the busiest city's lookups. The name is the database's text and
 * is only ever shown as text.
 */
export function cityDots(w: World): CityDot[] {
  const all = w.regions.flatMap((r) => (r.cities ?? []).map((c) => ({ cc: r.cc, c })));
  const top = Math.max(1, ...all.map((x) => x.c.weighted));
  return all
    .filter(({ c }) => Number.isFinite(c.lat) && Number.isFinite(c.lon) && c.lat >= -90 && c.lat <= 90 && c.lon >= -180 && c.lon <= 180)
    .map(({ cc, c }) => {
      const p = project(c.lon, c.lat);
      return { id: `city:${cc}:${c.name}`, cc, name: c.name, x: p.x, y: p.y, r: Math.round((2 + 3 * Math.sqrt(c.weighted / top)) * 10) / 10, weighted: c.weighted };
    });
}

/** The cities of every region, busiest first, for the table (at most `limit`). */
export function cityRows(w: World, limit = 100): { cc: string; city: City }[] {
  return w.regions
    .flatMap((r) => (r.cities ?? []).map((city) => ({ cc: r.cc, city })))
    .sort((a, b) => b.city.weighted - a.city.weighted || a.city.name.localeCompare(b.city.name))
    .slice(0, limit);
}

/** The words for why an upstream is not on the map (`unplaced` of the API). */
export const UNPLACED_WORDS: Record<string, string> = {
  private_address: 'Private address: a country database has no place for it',
  no_country: 'Not in the country database',
  host_name: 'A host name, with no address to place',
  no_point: 'Its country has no point on this map',
};

export interface UpstreamGroups {
  /** Upstreams on a country, grouped by it, the biggest group first. */
  countries: { cc: string; items: Marker[] }[];
  /** Well-known public anycast resolvers: no single location. */
  anycast: Marker[];
  /** Everything else, each with the reason in words. */
  unplaced: { marker: Marker; why: string }[];
}

const knownCode = (cc: string) => cc.length === 2 && cc !== 'ZZ' && cc !== 'XX';

/**
 * Sorts the upstreams into the three groups of the world view. A marker the API did not sort
 * (an older node: a country code of ZZ, or no country and no reason) is sorted here by the same rules.
 */
export function groupUpstreams(markers: Marker[]): UpstreamGroups {
  const byCc = new Map<string, Marker[]>();
  const anycast: Marker[] = [];
  const unplaced: { marker: Marker; why: string }[] = [];
  for (const m of markers) {
    const cc = (m.cc ?? '').toUpperCase();
    if (m.anycast) anycast.push(m);
    else if (cc && knownCode(cc) && countryPoint(cc)) byCc.set(cc, [...(byCc.get(cc) ?? []), m]);
    else {
      const reason = m.unplaced ?? (cc && knownCode(cc) ? 'no_point' : 'no_country');
      unplaced.push({ marker: m, why: UNPLACED_WORDS[reason] ?? reason });
    }
  }
  const countries = [...byCc.entries()].map(([cc, items]) => ({ cc, items })).sort((a, b) => b.items.length - a.items.length || a.cc.localeCompare(b.cc));
  return { countries, anycast, unplaced };
}

export interface MarkerPlaced {
  id: string;
  cc: string;
  x: number;
  y: number;
  /** The worst state among the upstreams in the country. */
  health: Health;
  count: number;
  names: string[];
}

const SEVERITY: Record<Health, number> = { red: 3, yellow: 2, green: 1, idle: 0 };

/**
 * One point per country with a count; the names are in the side list, never labels on the map.
 * A country that has an answer arc too gets its point nudged up, so the two do not sit on each other.
 */
export function placeMarkers(groups: UpstreamGroups, arcCountries: string[] = []): MarkerPlaced[] {
  const out: MarkerPlaced[] = [];
  for (const g of groups.countries) {
    const p = countryPoint(g.cc);
    if (!p) continue;
    const health = g.items.reduce<Health>((w, m) => (SEVERITY[m.health] > SEVERITY[w] ? m.health : w), 'idle');
    out.push({
      id: `mk:${g.cc}`,
      cc: g.cc,
      x: p.x,
      y: arcCountries.includes(g.cc) ? p.y - 14 : p.y,
      health,
      count: g.items.length,
      names: g.items.map((m) => m.name),
    });
  }
  return out;
}

/** What each reason means for the person looking, and what (if anything) they can do. */
export type Why = { code: string; title: string; body: string; admin: boolean };

export function whyUnavailable(reason: string | null | undefined): Why | null {
  switch (reason) {
    case 'geoip_off':
      return {
        code: reason,
        title: 'GeoIP is off',
        body: 'The world view places answers with a country database, which is never bundled and is downloaded only after an admin turns it on.',
        admin: true,
      };
    case 'geoip_missing':
      return {
        code: reason,
        title: 'The GeoIP database is not on this node yet',
        body: 'GeoIP is on, but this node has no database: it is still downloading, the download was not accepted, or it was deleted. The status says which.',
        admin: true,
      };
    case 'address_not_recorded':
      return {
        code: reason,
        title: "Answer addresses aren't recorded",
        body: "This node does not record the address each answer points at (a node of an older version does not), so arcs can't be drawn for it. The upstreams' own locations are shown instead.",
        admin: false,
      };
    case 'privacy':
      return {
        code: reason,
        title: 'Privacy level 3 keeps nothing per lookup',
        body: 'At query-log privacy level 3 only counters are kept, so no answer can be placed.',
        admin: false,
      };
    default:
      return null;
  }
}

/** True when the view shows only where the upstreams are, not where answers point. */
export const upstreamsOnly = (w: World): boolean => w.regions.length === 0 && w.markers.length > 0;

export function summary(w: World, placed: Placed): string {
  if (w.regions.length === 0) {
    if (!w.markers.length) return 'Nothing is placed.';
    const g = groupUpstreams(w.markers);
    const on = g.countries.reduce((n, c) => n + c.items.length, 0);
    if (on === 0) return `No upstream is on a country, ${g.anycast.length} anycast, ${g.unplaced.length} not placed. No answers placed.`;
    return `${on} upstream${on === 1 ? '' : 's'} placed in ${g.countries.length} ${g.countries.length === 1 ? 'country' : 'countries'}, ${g.anycast.length} anycast, ${g.unplaced.length} not placed. No answers placed.`;
  }
  const top = w.regions.slice(0, 3).map((r) => `${countryName(r.cc)} ${r.count}`);
  return `${w.regions.length} countries, ${placed.arcs.length} drawn. Busiest: ${top.join(', ')}.`;
}
