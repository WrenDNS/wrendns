// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: OBS-902, NFR-001 (T26.4, T26.9, T26.10) - the words of the GeoIP card: the states, sizes
// and times, and the three editions of the database. Error descriptions live in `/data/ui-data.json`.
import { uiData } from './ui-data.svelte';

export const STATE_WORDS: Record<string, string> = {
  off: 'Off: nothing is fetched',
  missing: 'On, with no database on this node yet',
  downloading: 'Downloading',
  ready: 'Ready',
  failed: 'The last fetch failed',
};

/** What each error code means, in words (loaded reactively from `/data/ui-data.json`). */
export const errorWord = (code?: string | null): string | undefined => (code ? uiData.geoipErrorWords[code] : undefined);

export const when = (iso?: string | null) => (iso ? new Date(iso).toLocaleString() : '');

export const size = (b: number) =>
  b >= 1073741824 ? `${(b / 1073741824).toFixed(1)} GiB` : b >= 1048576 ? `${(b / 1048576).toFixed(1)} MiB` : `${Math.max(1, Math.round(b / 1024))} KiB`;

export const percent = (a: number, b: number) => (b > 0 ? Math.min(100, Math.floor((a / b) * 100)) : 0);

/** The editions of the database, as the card offers them (sizes are of DB-IP's files of 2026-11: about). */
export const EDITIONS = [
  { id: 'country', switch: 'geoip-db-country', title: 'Country', product: 'IP to Country Lite', size: 'about 5 MB to download, 6 MB on disk', gives: 'the country of an address (the world view)' },
  { id: 'city', switch: 'geoip-db-city', title: 'City', product: 'IP to City Lite', size: 'about 60 MB to download, 127 MB on disk', gives: 'region, city and coordinates (the file also answers the country)' },
  { id: 'network_owner', switch: 'geoip-db-network-owner', title: 'Network owner', product: 'IP to ASN Lite', size: 'about 5 MB to download, 10 MB on disk', gives: 'the network owner and its AS number' },
] as const;

export type EditionId = (typeof EDITIONS)[number]['id'];
