import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { vitePreprocess } from '@sveltejs/vite-plugin-svelte';

// A scoped-style class is `s` and a short hash, not `svelte-` and the full hash: the name is
// written on every element of a component and in every one of its selectors, so a shorter one
// saves bytes against the bundle budget (ADR-1020).
//
// REQ: OPS-013 — two builds of the same commit must give the same bundle, so the short names
// are fixed here, before anything compiles. Each styled component's hash comes from its path
// under ui/, and each gets the shortest prefix (two characters at least) that no other styled
// component shares. The result does not depend on the order in which Vite compiles components;
// handing out names first come, first served did, and two clean builds then differed.
const root = dirname(fileURLToPath(import.meta.url));
const MIN = 2;

const key = (rel) => BigInt(`0x${createHash('sha256').update(rel).digest('hex')}`).toString(36);

function styledComponents(dir) {
  const found = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) found.push(...styledComponents(path));
    else if (entry.name.endsWith('.svelte') && readFileSync(path, 'utf8').includes('<style')) {
      found.push(relative(root, path).split(sep).join('/'));
    }
  }
  return found;
}

const shared = (a, b) => {
  let n = 0;
  while (n < a.length && n < b.length && a[n] === b[n]) n += 1;
  return n;
};

const full = new Map(styledComponents(join(root, 'src')).map((rel) => [rel, key(rel)]));
const sorted = [...new Set(full.values())].sort();
const short = new Map();
sorted.forEach((h, i) => {
  // In sorted order the longest prefix a hash shares is with a neighbour.
  const near = Math.max(i > 0 ? shared(h, sorted[i - 1]) : 0, i + 1 < sorted.length ? shared(h, sorted[i + 1]) : 0);
  short.set(h, h.slice(0, Math.max(MIN, near + 1)));
});

const cssHash = ({ filename, css, hash }) => {
  const rel = filename ? relative(root, filename.split('?')[0]).split(sep).join('/') : '';
  const h = full.get(rel);
  // A component outside ui/src (a dev-only tool, say) keeps Svelte's full hash: still fixed.
  return h ? `s${short.get(h)}` : `svelte-${hash(rel || css)}`;
};

export default {
  preprocess: vitePreprocess(),
  compilerOptions: { cssHash },
};
