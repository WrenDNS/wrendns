import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

// REQ: API-005 — built to ui/dist and embedded in the binary (ADR-009, ADR-030).
// `npm run dev` proxies the API to a local server (`wrendns run`, API on :8053).
const api = process.env.WRENDNS_API ?? 'http://127.0.0.1:8053';

// The glossary URL carries this content hash, so a cached copy from before an upgrade is never
// used with the new UI (the node still sends it with a one-hour max-age).
const helpVersion = createHash('sha256').update(readFileSync('../docs/help/topics.json')).digest('hex').slice(0, 12);
// The brand glyphs are served the same way (ADR-1125 point 25), with their own hash.
const brandsVersion = createHash('sha256').update(readFileSync('src/lib/icons/brands.json')).digest('hex').slice(0, 12);
const brandMapVersion = createHash('sha256').update(readFileSync('src/lib/icons/brand-map.json')).digest('hex').slice(0, 12);
const worldDataVersion = createHash('sha256').update(readFileSync('src/lib/world-data.json')).digest('hex').slice(0, 12);
const uiDataVersion = createHash('sha256').update(readFileSync('src/lib/ui-data.json')).digest('hex').slice(0, 12);

export default defineConfig({
  plugins: [svelte()],
  define: {
    __HELP_VERSION__: JSON.stringify(helpVersion),
    __BRANDS_VERSION__: JSON.stringify(brandsVersion),
    __BRAND_MAP_VERSION__: JSON.stringify(brandMapVersion),
    __WORLD_DATA_VERSION__: JSON.stringify(worldDataVersion),
    __UI_DATA_VERSION__: JSON.stringify(uiDataVersion),
  },
  base: '/',
  build: {
    outDir: 'dist',
    assetsDir: 'assets',
    target: 'es2022',
    sourcemap: false,
    modulePreload: { polyfill: false },
    // The binary serves these files under a strict CSP: never inline anything.
    assetsInlineLimit: 0,
    // Keep all eagerly-loaded JS in the entry chunk so gzip shares one dictionary instead of
    // splitting a second synchronous shared chunk, while Map, World, UpdateFlow, and Assistant
    // (plus their CSS files) stay lazy-loaded.
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              name: 'index',
              test: (id: string) =>
                !id.includes('/pages/Map.svelte') &&
                !id.includes('/pages/World.svelte') &&
                !id.includes('/pages/Assistant.svelte') &&
                !id.includes('/lib/assistant-md.ts') &&
                !id.includes('/components/SafeMarkdown.svelte') &&
                !id.includes('/lib/map.ts') &&
                !id.includes('/lib/world-core.ts') &&
                !id.includes('/lib/world-atlas') &&
                !id.includes('/components/update/'),
            },
          ],
        },
      },
    },
  },
  server: {
    proxy: { '/api': api, '/metrics': api, '/help': api, '/icons': api, '/world': api, '/data': api },
    // The help glossary lives in docs/help/ (shared with the site).
    fs: { allow: ['..'] },
  },
});
