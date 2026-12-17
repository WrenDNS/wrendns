// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: FLT-005, OBS-903 (T58.2) — a toast that says what an action did, with Undo for 10 seconds
// and a link to what it changed.
import type { Done } from './log-actions';

export type Toast = Done & { id: number };
export const UNDO_MS = 10_000;

export const toasts = $state<{ items: Toast[] }>({ items: [] });
let seq = 0;

export function dismiss(id: number) {
  toasts.items = toasts.items.filter((t) => t.id !== id);
}

export function showToast(d: Done): number {
  const id = ++seq;
  toasts.items = [...toasts.items.slice(-2), { ...d, id }];
  setTimeout(() => dismiss(id), UNDO_MS);
  return id;
}
