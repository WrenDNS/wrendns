// Icon lab — the brand glyphs (`/icons/brands.json`) and domain map (`/icons/brand-map.json`) are
// static data served by the node outside `ui/dist` (ADR-1020 amendment, ADR-1125 point 25), fetched
// lazily once when brand icons are enabled, so monogram/off modes never fetch them and the UI size
// budget does not carry static icon tables.
export const brandData = $state<{
  ready: boolean;
  data: Record<string, [string, string, number?]>;
  of: Record<string, string>;
  title: Record<string, string>;
}>({
  ready: false,
  data: {},
  of: {},
  title: {},
});

/** Content hashes set at build time (vite.config.ts): a cached copy never outlives the UI. */
declare const __BRANDS_VERSION__: string;
declare const __BRAND_MAP_VERSION__: string;

let started = false;
export function ensureBrands(): void {
  if (started) return;
  started = true;
  Promise.all([
    fetch(`/icons/brands.json?v=${__BRANDS_VERSION__}`).then((r) => {
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return r.json() as Promise<Record<string, [string, string, number?]>>;
    }),
    fetch(`/icons/brand-map.json?v=${__BRAND_MAP_VERSION__}`).then((r) => {
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return r.json() as Promise<{ of: Record<string, string>; title: Record<string, string> }>;
    }),
  ])
    .then(([data, map]) => {
      brandData.data = data;
      brandData.of = map.of;
      brandData.title = map.title;
      brandData.ready = true;
    })
    .catch(() => {
      // No glyphs (a failed fetch): names fall back to their monogram, nothing else is affected.
      started = false;
    });
}

/** Longest matching domain suffix lookup against the fetched brand map. */
export function lookupBrand(name: string): string | null {
  const parts = name.trim().toLowerCase().replace(/\.$/, '').split('.');
  for (let k = 0; k < parts.length - 1; k++) {
    const slug = brandData.of[parts.slice(k).join('.')];
    if (slug) return slug;
  }
  return null;
}

export const lookupBrandTitle = (slug: string): string => brandData.title[slug] ?? slug;

/** Privacy-hashed label (`h` + 16 hex digits) carries no domain icon. */
export const isHashed = (name: string): boolean =>
  /^h[0-9a-f]{16}$/.test(name.trim().toLowerCase().replace(/\.$/, ''));
