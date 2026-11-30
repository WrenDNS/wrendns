// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: OBS-902, OBS-003 (T26.12, ADR-1122 sections 2 and 6) - the pure parts of the query log's
// "Where answers point": the words for a row's place and for why a page has none. The place comes
// from a database file the node downloaded (names cleaned there): every string here is shown as
// text, never as markup.
import type { S } from './api';

export type Place = S['QueryLocation'];

/** What a row shows beside the address: the country code, else nothing. */
export function placeShort(l: Place | null | undefined): string {
  return l?.country ?? '';
}

/** The place in words for the hover: city, region and country, the owner and the database. */
export function placeTitle(l: Place | null | undefined): string {
  if (!l) return '';
  const where = [l.city, l.region, l.country].filter((x): x is string => !!x).join(', ');
  const who = l.networkOwner ? (l.asn ? `${l.networkOwner} (AS${l.asn})` : l.networkOwner) : l.asn ? `AS${l.asn}` : '';
  const radius = l.accuracyKm ? `within about ${l.accuracyKm} km` : '';
  return [where, who, radius, `database ${l.db}`].filter(Boolean).join(' · ');
}

export interface Unplaced {
  title: string;
  body: string;
  /** True when an admin's setting is the way out (the page links to it). */
  admin: boolean;
}

/** Why a page asked to place its rows has none, or fewer (`locationUnavailable` of the API). */
export function whyNotPlaced(code: string | null | undefined, live = false): Unplaced | null {
  switch (code) {
    case 'geoip_off':
      return {
        title: 'GeoIP is off',
        body: 'Destinations are placed with the GeoIP databases, which an admin turns on in Settings, Query handling, GeoIP database.',
        admin: true,
      };
    case 'geoip_missing':
      return {
        title: 'The GeoIP database is not on this node yet',
        body: 'GeoIP is on, but this node has no database to place addresses with: it is still downloading, was refused or was deleted.',
        admin: true,
      };
    case 'privacy':
      return {
        title: 'Privacy level above 0',
        body: 'At a query-log privacy level above 0 no address is placed: an address often names the site, so the place is as private as the address.',
        admin: false,
      };
    case 'budget':
      // A live stream has its own limits (1,024 addresses kept, 200 new places a second), not a page's.
      if (live) {
        return {
          title: 'Some live rows were not placed',
          body: 'Live rows are placed at a limited rate, so that DNS is never slowed, and some are shown without a place. The stored log places them: turn Live off to see them.',
          admin: false,
        };
      }
      return {
        title: 'Some destinations were not placed',
        body: 'This node gives each request at most 1,000 addresses and a quarter of a second at the databases, so that DNS is never slowed. The rows past that have no place; search again or narrow the search.',
        admin: false,
      };
    default:
      return null;
  }
}

/** What a live row says when it was not placed (`locationUnavailable` of a stream row). */
export function whyRowNotPlaced(code: string | null | undefined): string {
  return code === 'budget' ? 'Not placed: this stream places 200 new addresses a second' : (whyNotPlaced(code)?.title ?? '');
}
