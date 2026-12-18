// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: DSC-918 (T31.11c; ADR-1118 note (e) of 2026-11-30) - the UI's second entry: the CMDB
// companion's own pages (src/cmdb/), built to dist-cmdb/ and compiled into `wrendns-cmdb`
// (crates/wrendns-cmdb/src/ui.rs), under their own budget of 256 KiB gzipped, which
// `node scripts/postbuild.mjs dist-cmdb 256` enforces (`npm run build:cmdb` fails over it).
// The node's entry (vite.config.ts, dist/) is not touched: one entry failing cannot break the other.
//
// The help glossary is the shared docs/help/topics.json; only its `cmdb-companion-*` topics are
// bundled (the virtual module below), so the companion carries no other topic and needs no route.
//
// `npm run dev:cmdb` proxies the API to a local companion (`wrendns-cmdb serve`, :8090).
import { readFileSync } from 'node:fs';
import { defineConfig, type Plugin } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

const api = process.env.WRENDNS_CMDB_API ?? 'http://127.0.0.1:8090';
const HELP_ID = 'virtual:cmdb-help';
export const CMDB_HELP_PREFIX = 'cmdb-companion-';

function cmdbHelp(): Plugin {
  return {
    name: 'cmdb-help',
    resolveId: (id) => (id === HELP_ID ? `\0${HELP_ID}` : null),
    load(id) {
      if (id !== `\0${HELP_ID}`) return null;
      const file = new URL('../docs/help/topics.json', import.meta.url);
      this.addWatchFile(file.pathname);
      const all = JSON.parse(readFileSync(file, 'utf8')).topics as { id: string }[];
      const topics = all.filter((t) => t.id.startsWith(CMDB_HELP_PREFIX));
      return `export default ${JSON.stringify(topics)};`;
    },
  };
}

export default defineConfig({
  root: 'src/cmdb',
  plugins: [svelte(), cmdbHelp()],
  base: '/',
  publicDir: false,
  build: {
    outDir: '../../dist-cmdb',
    emptyOutDir: true,
    assetsDir: 'assets',
    target: 'es2022',
    sourcemap: false,
    modulePreload: { polyfill: false },
    // The companion serves these files under a strict CSP: never inline anything.
    assetsInlineLimit: 0,
  },
  server: {
    proxy: { '/api': api, '/.well-known': api, '/healthz': api },
    fs: { allow: ['..', '../..', '../../..'] },
  },
});
