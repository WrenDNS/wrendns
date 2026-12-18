// REQ: API-011 (T3.11 AC) — every help id used in the UI exists in docs/help/topics.json, and
// every topic not marked `general` is used somewhere. Run by `npm run check:help` in CI.
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';

const here = import.meta.dirname;
const topics = JSON.parse(readFileSync(resolve(here, '../../docs/help/topics.json'), 'utf8')).topics;
const ids = new Map(topics.map((t) => [t.id, t]));

const used = new Map();
function walk(dir) {
  for (const f of readdirSync(dir)) {
    const p = join(dir, f);
    if (statSync(p).isDirectory()) walk(p);
    else if (/\.(svelte|ts|json)$/.test(f)) {
      // A HelpButton tag, or a ConfigEditor field's `helpTopic` (in TS/Svelte or ui-data.json).
      for (const m of readFileSync(p, 'utf8').matchAll(/<HelpButton id="([^"]+)"|helpTopic: '([^']+)'|"helpTopic":\s*"([^"]+)"/g)) {
        const id = m[1] ?? m[2] ?? m[3];
        used.set(id, [...(used.get(id) ?? []), p.slice(resolve(here, '..').length + 1)]);
      }
    }
  }
}
// REQ: DSC-918 (T31.11c) - src/ includes the companion's pages (src/cmdb/); their topics are the
// `cmdb-companion-*` ones, bundled by vite.cmdb.config.ts.
walk(resolve(here, '../src'));

const errors = [];
// `npm run dev` must reach the node's glossary route, or every help panel fails in development.
if (!/proxy:[^}]*'\/help'/.test(readFileSync(resolve(here, '../vite.config.ts'), 'utf8'))) errors.push("vite.config.ts dev proxy has no '/help' entry");
for (const [id, where] of used) if (!ids.has(id)) errors.push(`unknown help id "${id}" in ${where.join(', ')}`);
for (const t of topics) {
  if (!t.general && !used.has(t.id)) errors.push(`topic "${t.id}" isn't used in the UI (use it, or mark it general)`);
  for (const k of ['id', 'title', 'term', 'summary']) if (!t[k]) errors.push(`topic "${t.id}" has no ${k}`);
}
const dupes = topics.map((t) => t.id).filter((id, i, a) => a.indexOf(id) !== i);
for (const d of dupes) errors.push(`topic "${d}" is defined twice`);
if (errors.length) {
  for (const e of errors) console.error(`help: ${e}`);
  process.exit(1);
}
console.log(`help: ${used.size} topics used, ${topics.length} defined, all consistent`);
