// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-910, CLU-902, OPS-903 (T43.7; ADR-1124 points 4, 13 to 15, 18, 19; design 8.1, 8.4) — the
// update chunk's words: the plan's blockers and skips, a step's code (the helper's, the guard's, a
// node's refusal), and every problem code of the update routes as a sentence. The sentences are the
// glossary's `update-codes` items (ADR-1125 point 25); this file only picks the key.
import { ApiError } from '../../api';
import { clock, known, say, sentence } from '../../updates.svelte';

/**
 * A blocker in words. REQ: API-910 (ADR-1125 point 27) — only a reason the glossary knows: a reason
 * it doesn't know (a return address can carry any) is never echoed.
 */
export const blockerText = (b: string) => (b && known(b) ? sentence(say(b)) : say('problem:update_blocked'));
export const skipText = (r: string) => say(r);
export const codeText = (c: string | undefined) => (c ? say(c) : '');

/** Skips whose step is the node's own manual step (`howFor`). */
export const MANUAL_SKIPS = new Set(['container', 'helm', 'ephemeral', 'no_ui_updates', 'helper_missing', 'helper_unreachable', 'updates_off', 'units_outdated', 'not_native', 'too_old', 'channel', 'no_asset']);

/** A failed update request in words: `code:reason` (or `code:field`), else the code, else the server's own. */
export function problemText(e: unknown): string {
  if (!(e instanceof ApiError)) return e instanceof Error ? e.message : String(e);
  if (e.code === 'update_blocked') return blockerText(e.reason ?? '');
  const wait = e.retryAfter ? ` ${say('retry_in', { wait: clock(e.retryAfter) })}` : '';
  const sub = e.reason ?? e.field;
  const key = [`problem:${e.code}:${sub}`, `problem:${e.code}`].find(known);
  return (key ? say(key) : e.message) + wait;
}
