// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: FLT-005, OBS-903 (T58.2) — a toast that says what an action did, with Undo for 10 seconds
// and a link to what it changed. The clock stops while the pointer or the keyboard is on the toast
// (WCAG 2.2.1), and an action started from the keyboard puts the focus on Undo.
import type { Done } from './log-actions';

export type Toast = Done & { id: number; focus?: boolean; back?: HTMLElement; backKey?: string };
export const UNDO_MS = 10_000;
const MAX = 4;

export const toasts = $state<{ items: Toast[] }>({ items: [] });
const clocks = new Map<number, { timer: ReturnType<typeof setTimeout>; left: number; at: number }>();
let seq = 0;

/** Where the focus goes when a toast that holds it closes: the opener, else that row's button now, else the first one. */
function focusBack(t: Toast) {
  const key = t.backKey ?? t.back?.dataset.rowkey;
  const el = t.back?.isConnected ? t.back : (key && document.querySelector<HTMLElement>(`[data-rowkey="${CSS.escape(key)}"]`)) || document.querySelector<HTMLElement>('[data-testid="row-menu-btn"]');
  el?.focus();
}

/** Close a toast; focus that was inside it is given back (to the row's button). */
export function dismiss(id: number) {
  const t = toasts.items.find((x) => x.id === id);
  const had = t && document.getElementById(`toast-${id}`)?.contains(document.activeElement);
  const c = clocks.get(id);
  if (c) clearTimeout(c.timer);
  clocks.delete(id);
  toasts.items = toasts.items.filter((x) => x.id !== id);
  if (t && had) focusBack(t);
}

function start(id: number, left: number) {
  clocks.set(id, { timer: setTimeout(() => dismiss(id), left), left, at: Date.now() });
}
/** Stop the clock (pointer or focus is on the toast). */
export function hold(id: number) {
  const c = clocks.get(id);
  if (!c || c.at === 0) return; // already stopped
  clearTimeout(c.timer);
  clocks.set(id, { ...c, left: Math.max(1_000, c.left - (Date.now() - c.at)), at: 0 });
}
/** Start it again with what was left. */
export function release(id: number) {
  const c = clocks.get(id);
  if (c && c.at === 0) start(id, c.left);
}

/** `focus`: the action came from the keyboard, so Undo takes the focus; `back` is where it goes when the toast closes. */
export function showToast(d: Done, opts: { focus?: boolean; back?: HTMLElement } = {}): number {
  const id = ++seq;
  const items = [...toasts.items, { ...d, id, ...opts }];
  // A toast with a live Undo keeps it until its own time is up; only older ones without Undo make room.
  while (items.length > MAX) {
    const i = items.findIndex((t) => !t.undo);
    if (i < 0) break;
    clocks.delete(items[i].id);
    items.splice(i, 1);
  }
  toasts.items = items;
  start(id, UNDO_MS);
  return id;
}
