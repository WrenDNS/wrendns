// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: OBS-902, API-005 (ADR-1020 amendment) — lazy loader for `/world/data.json`, served outside
// `ui/dist` by the node like `/help/topics.json` and `/icons/brands.json`.
import { setWorldData } from './world-core';

export const worldAtlas = $state({ ready: false });

declare const __WORLD_DATA_VERSION__: string;

let started = false;
export function ensureWorldAtlas(): void {
  if (started || worldAtlas.ready) return;
  started = true;
  fetch(`/world/data.json?v=${__WORLD_DATA_VERSION__}`)
    .then((r) => {
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return r.json() as Promise<{ landMask: string; countryData: string }>;
    })
    .then((d) => {
      setWorldData(d.landMask, d.countryData);
      worldAtlas.ready = true;
    })
    .catch(() => {
      started = false;
    });
}
