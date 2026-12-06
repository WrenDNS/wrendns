<script lang="ts">
  // REQ: OBS-039 (ADR-167) — a small mark left of a domain name, drawn from what the UI already
  // knows: no request is made for it, so nothing about a person's queries leaves the page.
  //  - A name the brand map knows gets the brand's colour and glyph (Simple Icons, CC0; Bootstrap Icons, MIT,
  //    for the marks Simple Icons dropped: its glyphs sit on a 16 grid, the others on 24).
  //  - Every other name gets a monogram in a stable colour: the same owner is always the same
  //    colour. "Monogram only" gives every name one, and never loads the brand glyphs.
  //  - A name of the network itself (.arpa, .lan, .local, Kubernetes) gets a quiet house.
  //  - A name the privacy level hid (a hash) gets nothing; "Off" draws nothing at all.
  // Decorative: the name beside it is the label, so it is hidden from screen readers.
  //
  // One saturated thing in a list: brand tiles carry the colour, so a recognisable name is found
  // at a glance; monograms are the brand's quiet neutrals (T33.6, ADR-1042), so the
  // rest recedes. Near-black marks flip to a light tile in the dark theme, where black would
  // vanish. A blocked name wears the same mark with most of its colour drained.
  import { registrable, letterOf, isInternal, isHashed, inkFor, luminance } from './map';
  import { brandData, ensureBrands, lookupBrand, lookupBrandTitle } from './brands.svelte';
  import { iconPrefs } from './prefs.svelte';
  import { ICON_PX } from './prefs';

  let { name, quiet = false }: { name: string; quiet?: boolean } = $props();

  const shown = $derived(iconPrefs.style !== 'off' && !isHashed(name));
  const size = $derived(ICON_PX[iconPrefs.size]);
  const wantsBrand = $derived(shown && iconPrefs.style === 'brand');
  $effect(() => {
    if (wantsBrand) ensureBrands();
  });
  const slug = $derived(wantsBrand && brandData.ready ? lookupBrand(name) : null);
  const glyph = $derived(slug ? brandData.data[slug] : undefined);
  const reg = $derived(registrable(name));
  const letter = $derived(letterOf(reg));
  const hex = $derived(glyph?.[0] ?? '000000');
  const dim = $derived(!!glyph && luminance(hex) < 0.05);
  const grid = $derived(glyph?.[2] ?? 24);

  type Kind = 'brand' | 'wait' | 'house' | 'mono';
  const kind = $derived.by((): Kind => {
    if (slug) return glyph ? 'brand' : 'wait';
    return isInternal(name) ? 'house' : 'mono';
  });
  const inner = $derived(Math.round(size * 0.6));
</script>

{#if shown}
  <span
    class="ic {kind}"
    class:dim
    class:quiet
    data-testid="domain-icon"
    data-kind={kind}
    data-size={size}
    style:--s="{size}px"
    style:--bg={'#' + hex}
    style:--ink={inkFor(hex)}
    title={slug ? lookupBrandTitle(slug) : undefined}
    aria-hidden="true"
  >
    {#if kind === 'brand' && glyph}
      <svg viewBox="0 0 {grid} {grid}" width={inner} height={inner} fill="currentColor"><path d={glyph[1]} /></svg>
    {:else if kind === 'house'}
      <svg viewBox="0 0 24 24" width={inner} height={inner} fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 11.5 12 4l8 7.5V20a1 1 0 0 1-1 1h-4.5v-6h-5v6H5a1 1 0 0 1-1-1z" /></svg>
    {:else if kind === 'mono'}
      {letter}
    {/if}
  </span>
{/if}

<style>
  .ic {
    flex: none;
    display: inline-grid;
    place-items: center;
    box-sizing: border-box;
    width: var(--s);
    height: var(--s);
    border-radius: calc(var(--s) * 0.28);
    font-size: calc(var(--s) * 0.5);
    font-weight: 650;
    line-height: 1;
    font-family: inherit;
    letter-spacing: 0;
    user-select: none;
    vertical-align: middle;
  }
  /* A name with no known mark: its letter, quiet, in the brand's neutrals (no hashed rainbow; T33.6). */
  .mono {
    background: var(--surface-2);
    color: var(--muted);
  }
  .brand {
    background: var(--bg);
    color: var(--ink);
    border: 1px solid var(--border);
  }
  .house {
    background: var(--surface-2);
    color: var(--muted);
  }
  .wait {
    background: var(--surface-2);
  }
  .quiet {
    filter: saturate(0.3);
  }
  :global(:root[data-theme='dark']) .brand.dim {
    background: var(--text);
    color: var(--bg);
  }
  @media (prefers-color-scheme: dark) {
    :global(:root:not([data-theme='light'])) .brand.dim {
      background: var(--text);
      color: var(--bg);
    }
  }
</style>
