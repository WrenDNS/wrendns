// Icon lab — the brand glyphs are data the node serves (`/icons/brands.json`, embedded in the binary
// outside `ui/dist`, ADR-1020 amendment, ADR-1125 point 25), fetched once when the first icon needs
// one, so a page that shows none never pays for them and the UI's size budget does not carry them.
// A glyph is [brand colour, path, grid size]: the size is left out for the 24 grid of Simple Icons and
// is 16 for the glyphs of Bootstrap Icons.
export const brandData = $state<{ ready: boolean; data: Record<string, [string, string, number?]> }>({
  ready: false,
  data: {},
});

/** The content hash of `brands.json`, set at build time (vite.config.ts): a cached copy never outlives the UI. */
declare const __BRANDS_VERSION__: string;

let started = false;
export function ensureBrands(): void {
  if (started) return;
  started = true;
  fetch(`/icons/brands.json?v=${__BRANDS_VERSION__}`)
    .then((r) => {
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return r.json() as Promise<Record<string, [string, string, number?]>>;
    })
    .then((data) => {
      brandData.data = data;
      brandData.ready = true;
    })
    .catch(() => {
      // No glyphs (a failed fetch): names fall back to their monogram, nothing else is affected.
      started = false;
    });
}
