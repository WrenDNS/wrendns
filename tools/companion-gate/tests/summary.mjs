// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.19): print the recorded results as one Markdown table per test, one column
// per engine, for the design's section 5. Usage: node tests/summary.mjs

import { readFileSync, readdirSync, existsSync } from 'node:fs';

if (!existsSync('results')) {
  console.error('no results/ directory: run npm test first');
  process.exit(1);
}
const rows = readdirSync('results')
  .filter((f) => f.endsWith('.jsonl'))
  .flatMap((f) => readFileSync(`results/${f}`, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l)));
const engines = [...new Set(rows.map((r) => r.engine))];
const versions = Object.fromEntries(rows.map((r) => [r.engine, r.version]));
console.log(`Engines: ${engines.map((e) => `${e} ${versions[e]}`).join(', ')}\n`);
for (const t of [...new Set(rows.map((r) => r.test))]) {
  console.log(`### ${t}\n`);
  console.log(`| Check | ${engines.join(' | ')} |`);
  console.log(`|---|${engines.map(() => '---').join('|')}|`);
  const ids = [];
  for (const r of rows.filter((x) => x.test === t)) for (const c of r.checks) if (!ids.includes(c.id)) ids.push(c.id);
  for (const id of ids) {
    const cells = engines.map((e) => {
      const r = rows.filter((x) => x.test === t && x.engine === e).pop();
      const c = r && r.checks.find((x) => x.id === id);
      if (!c) return '';
      const v = typeof c.value === 'string' ? c.value : JSON.stringify(c.value);
      return c.verdict === 'differs' ? `**${v} (differs)**` : v;
    });
    console.log(`| ${id} | ${cells.join(' | ')} |`);
  }
  console.log('');
}
