// REQ: OBS-902 (T26.5, ADR-958 section 8) - synchronous world-view entry used by Node unit tests
// (`7-world.spec.ts`), initializing `world-core` from `world-data.ts`. The browser page
// (`World.svelte`) imports `world-core` directly and fetches `/world/data.json` on demand.
import { COUNTRY_DATA, LAND_MASK } from './world-data';
import { setWorldData } from './world-core';

setWorldData(LAND_MASK, COUNTRY_DATA);
export * from './world-core';
