// Precompresses dist/ for the embedded server and enforces the bundle budget: ≤ 620 KiB gzipped
// in total (`spec/07` §3, API-005; ADR-1020 raised it from 400 KiB, ADR-1137 from 512, ADR-1147 from 520, ADR-1151 from 536, ADR-1200 from 560, ADR-1238 from 600).
// REQ: DSC-918 (T31.11c; ADR-1118 note (e)) - `node scripts/postbuild.mjs dist-cmdb 256` does the
// same for the CMDB companion's pages (the UI's second entry, `npm run build:cmdb`) under their
// own 256 KiB budget; the companion embeds dist-cmdb/ as the node embeds dist/. A text file is replaced by
// its `x.gz` (when that is smaller): the binary embeds what dist/ holds, so a raw copy beside its
// `.gz` cost about the file's gzip size again in the image (NFR-001, ADR-168). The server sends
// the `.gz` to a browser that accepts gzip, and inflates it for any other client.
import { readdirSync, readFileSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { gzipSync, constants } from 'node:zlib';
import { fileURLToPath } from 'node:url';

// Arguments: the output directory under ui/ (default dist) and its budget in KiB (default 620).
const [distArg = 'dist', budgetArg = '620'] = process.argv.slice(2);
if (!/^[a-z][a-z0-9-]*$/.test(distArg) || !/^[0-9]+$/.test(budgetArg)) {
  console.error('usage: postbuild.mjs [dist-dir] [budget-KiB]');
  process.exit(2);
}
const DIST = fileURLToPath(new URL(`../${distArg}/`, import.meta.url));
const BUDGET = Number(budgetArg) * 1024; // ADR-1238 (the node, 620); the companion 256
const TEXT = /\.(html|js|css|svg|json|txt|map)$/;

function* walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) yield* walk(p);
    else yield p;
  }
}

let total = 0;
const rows = [];
for (const file of [...walk(DIST)]) {
  if (file.endsWith('.gz')) continue;
  const raw = readFileSync(file);
  let size = raw.length;
  if (TEXT.test(file)) {
    const gz = gzipSync(raw, { level: constants.Z_BEST_COMPRESSION });
    size = gz.length;
    if (gz.length < raw.length) {
      writeFileSync(`${file}.gz`, gz);
      unlinkSync(file);
    }
  }
  total += size;
  rows.push([relative(DIST, file), raw.length, size]);
}
rows.sort((a, b) => b[2] - a[2]);
for (const [f, raw, gz] of rows) {
  console.log(`${f.padEnd(40)} ${String(raw).padStart(9)} B  ${String(gz).padStart(8)} B gz`);
}
const kib = (n) => (n / 1024).toFixed(1);
console.log(`${distArg}: total ${kib(total)} KiB gzipped (budget ${kib(BUDGET)} KiB)`);
if (total > BUDGET) {
  console.error('error: the UI is over its size budget');
  process.exit(1);
}
