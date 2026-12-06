// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-005, OBS-902 (ADR-1020 amendment) — lazy loader for `/data/ui-data.json` (static form
// field metadata and GeoIP error descriptions), served outside `ui/dist` like `/help/topics.json`,
// `/icons/brands.json`, `/icons/brand-map.json`, and `/world/data.json`.
import type { Field } from './components/ConfigEditor.svelte';

export interface UiDataPayload {
  geoipErrorWords: Record<string, string>;
  tuning: Record<string, { fields: Field[]; note?: string }>;
  settingsFields: {
    rateLimit: Field[];
    exclusion: Field[];
    simulate: Field[];
    special: Field[];
  };
}

export const uiData = $state<{
  ready: boolean;
  geoipErrorWords: Record<string, string>;
  tuning: Record<string, { fields: Field[]; note?: string }>;
  settingsFields: UiDataPayload['settingsFields'];
}>({
  ready: false,
  geoipErrorWords: {},
  tuning: {},
  settingsFields: { rateLimit: [], exclusion: [], simulate: [], special: [] },
});

declare const __UI_DATA_VERSION__: string;

let inflight: Promise<void> | null = null;
export function ensureUiData(): Promise<void> {
  if (uiData.ready) return Promise.resolve();
  if (inflight) return inflight;
  inflight = fetch(`/data/ui-data.json?v=${__UI_DATA_VERSION__}`)
    .then((r) => {
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return r.json() as Promise<UiDataPayload>;
    })
    .then((d) => {
      uiData.geoipErrorWords = d.geoipErrorWords;
      uiData.tuning = d.tuning;
      uiData.settingsFields = d.settingsFields;
      uiData.ready = true;
    })
    .catch(() => {
      inflight = null;
    });
  return inflight;
}
