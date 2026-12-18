<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: FLT-005, OBS-903 (T58.3, ADR-1148 point 4) — before a quick rule or a log exclusion is
  // saved: which of the newest 1,000 logged names its pattern matches. One line per entry; a
  // pattern the server would refuse shows the reason. Nothing is changed.
  import { api, ApiError, type S } from '../api';

  let { entries, id = `match-preview-${Math.random().toString(36).slice(2, 8)}` }: { entries: { kind: string; pattern: string }[]; id?: string } = $props();

  // How many patterns are previewed at once (the server limits how often a person may ask).
  const max = 3;
  const skipped = $derived(Math.max(0, entries.filter((e) => e.pattern.trim()).length - max));

  type Row = { kind: string; pattern: string; res?: S['MatchPreview']; error?: string };
  let rows = $state<Row[]>([]);

  // What the server said about each line, kept so a pause in typing asks only about the lines that
  // changed. A "too many previews" answer is not kept: the line is asked again at the next pause.
  const known = new Map<string, Row>();
  const keyOf = (e: { kind: string; pattern: string }) => `${e.kind}\0${e.pattern.trim()}`;

  $effect(() => {
    const list = entries.filter((e) => e.pattern.trim()).slice(0, max);
    const show = () => (rows = list.flatMap((e) => known.get(keyOf(e)) ?? []));
    show();
    const fresh = list.filter((e) => !known.has(keyOf(e)));
    if (!fresh.length) return;
    // Wait for a pause in typing, and drop work that a newer pattern has overtaken.
    let live = true;
    const t = setTimeout(async () => {
      if (known.size > 50) known.clear();
      for (const e of fresh) {
        if (!live) return;
        const k = keyOf(e);
        if (known.has(k)) continue;
        try {
          known.set(k, { ...e, res: await api.matchPreview(e.kind, e.pattern.trim()) });
        } catch (err) {
          if (err instanceof ApiError && err.status === 429) {
            if (live) rows = [...rows.filter((r) => keyOf(r) !== k), { ...e, error: 'too many previews: wait a moment, then edit the line again' }];
            return;
          }
          known.set(k, { ...e, error: err instanceof ApiError ? err.detail : String(err) });
        }
        if (live) show();
      }
    }, 350);
    return () => {
      live = false;
      clearTimeout(t);
    };
  });

  const shown = 8;
</script>

<div id={id} role="status" aria-live="polite" data-testid="match-preview-box">
  {#each rows as r, i (i)}
    <div class="small" data-testid="match-preview">
      <code>{r.pattern}</code>:
      {#if r.error}
        <span class="bad-text" data-testid="match-preview-error">{r.error}</span>
      {:else if r.res}
        {#if r.res.names.length === 0}
          <span class="muted">matches none of the last {r.res.scanned} logged queries.</span>
        {:else}
          matches {r.res.names.length}{r.res.more ? '+' : ''} of {r.res.distinctNames} names ({r.res.matchedQueries} of {r.res.scanned}
          recent queries):
          <span class="mono">{r.res.names.slice(0, shown).map((n) => n.name).join(', ')}{r.res.names.length > shown ? ', …' : ''}</span>
        {/if}
      {/if}
    </div>
  {/each}
  {#if skipped > 0}
    <div class="muted small">Previewing the first {max} patterns; the other {skipped} are checked when you apply.</div>
  {/if}
</div>
