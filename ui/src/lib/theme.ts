// SPDX-License-Identifier: AGPL-3.0-or-later
// Shared browser helpers (theme change observer, CSS custom property lookup, clipboard).

/** Calls `onChange` whenever the OS color scheme or `data-theme` attribute changes; returns a cleanup callback. */
export function watchTheme(onChange: () => void): () => void {
  const mq = window.matchMedia('(prefers-color-scheme: dark)');
  mq.addEventListener('change', onChange);
  const obs = new MutationObserver(onChange);
  obs.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
  return () => {
    mq.removeEventListener('change', onChange);
    obs.disconnect();
  };
}

/** Resolves a CSS variable name (`--muted`) on `:root`, or returns a literal color unchanged. */
export function cssColor(c: string): string {
  return c.startsWith('--') ? getComputedStyle(document.documentElement).getPropertyValue(c).trim() : c;
}

/** Copies plain text to the clipboard; returns false when clipboard access is unavailable. */
export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}
