// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: CLU-003 (ADR-045 amended 2026-12-19) — a change to users, tokens, wall displays or roles made on a
// replica is applied on the primary and reaches this node a moment later. So the list is read at once,
// and again until the change is here. On the primary the extra reads show the same list.

import { ApiError } from './api';

/** The change was sent to the primary and no answer came back: the list may hold it all the same. */
export const mayBeApplied = (e: unknown): boolean => e instanceof ApiError && e.code === 'outcome_unknown';

/** When the list is read again, in milliseconds after the change. */
const AGAIN_MS = [1500, 4000, 9000];

/** Reads the list now and a few times more. Awaits only the first read. */
export async function afterChange(load: () => Promise<void>): Promise<void> {
  await load();
  for (const ms of AGAIN_MS) setTimeout(() => void load(), ms);
}
