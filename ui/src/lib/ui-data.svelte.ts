// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-005, OBS-902 (ADR-1020 amendment) — lazy loader for `/data/ui-data.json` (static form
// field metadata and GeoIP error descriptions), served outside `ui/dist` like `/help/topics.json`,
// `/icons/brands.json`, `/icons/brand-map.json`, and `/world/data.json`.
import type { Field } from './components/ConfigEditor.svelte';

/** REQ: API-917 (T31.34) — the explanations of the page for the names that companions set. The page works without them. */
export type CompanionNameWords = Partial<
  Record<'intro' | 'registered' | 'register' | 'cmdbPreset' | 'full' | 'records' | 'replace' | 'managed' | 'link' | 'findable' | 'held' | 'unreadable' | 'conflict' | 'waiting' | 'waitingStopped' | 'separate' | 'sso' | 'noPrimary' | 'fromApproval', string>
> & { steps?: string[]; reads?: Record<string, string>; states?: Record<string, string>; cert?: Record<string, string>; discovery?: { own?: string; wildcard?: string; unknown?: string; shared?: string; states?: Record<string, string> } };

export interface UiDataPayload {
  companionNames: CompanionNameWords;
  geoipErrorWords: Record<string, string>;
  tuning: Record<string, { fields: Field[]; note?: string }>;
  settingsFields: {
    rateLimit: Field[];
    exclusion: Field[];
    simulate: Field[];
    special: Field[];
    rollout: Field[];
  };
  agentScopes: [string, string][];
  pageFields: {
    list: Field[];
    schedule: Field[];
    group: Field[];
    upstream: Field[];
    upstreamGroup: Field[];
    alertDestination: Field[];
    alertRule: Field[];
    sink: Field[];
  };
}

export const uiData = $state<{
  ready: boolean;
  companionNames: CompanionNameWords;
  geoipErrorWords: Record<string, string>;
  tuning: Record<string, { fields: Field[]; note?: string }>;
  settingsFields: UiDataPayload['settingsFields'];
  agentScopes: [string, string][];
  pageFields: UiDataPayload['pageFields'];
}>({
  ready: false,
  companionNames: {},
  geoipErrorWords: {},
  tuning: {},
  settingsFields: { rateLimit: [], exclusion: [], simulate: [], special: [], rollout: [] },
  agentScopes: [],
  pageFields: { list: [], schedule: [], group: [], upstream: [], upstreamGroup: [], alertDestination: [], alertRule: [], sink: [] },
});

export function patchFields(
  base: Field[],
  overrides: Record<string, Partial<Field>>,
  each?: (f: Field) => Partial<Field> | undefined,
): Field[] {
  return base.map((f) => {
    const o = overrides[f.key];
    const e = each?.(f);
    return o || e ? { ...f, ...e, ...o } : f;
  });
}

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
      uiData.companionNames = d.companionNames;
      uiData.tuning = d.tuning;
      uiData.settingsFields = d.settingsFields;
      uiData.agentScopes = d.agentScopes;
      uiData.pageFields = d.pageFields;
      uiData.ready = true;
    })
    .catch(() => {
      inflight = null;
    });
  return inflight;
}
