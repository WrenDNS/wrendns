// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: OBS-902 - the Settings link that brings the Home country field into view. It lives apart from
// world.ts on purpose: GeoipCard (in Settings) reads it, and world.ts carries the map data, which
// must stay in the World page's own chunk.

/** The Settings link that brings the Home country field into view (GeoipCard reads `focus`). */
export const HOME_COUNTRY_LINK = { tab: 'queries', focus: 'home-country' } as const;
