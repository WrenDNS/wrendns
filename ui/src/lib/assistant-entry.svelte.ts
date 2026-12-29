// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-913, AGT-901 (T59.5) — shared availability state and launcher for "Ask the assistant about
// this" entry points across the query log, device drawer, and health reasons. Kept separate from
// Assistant.svelte so the Assistant page stays a lazy-loaded chunk.
import { api, type S } from './api';
import { navigate } from './router.svelte';

export const assistantEntry = $state({ available: false });

let inflight: Promise<void> | null = null;

/** Checks whether the assistant is enabled, has a key, and is usable by this session. */
export function refreshAssistantEntry(): Promise<void> {
  if (inflight) return inflight;
  inflight = api
    .assistantConversations(false, 1)
    .then((res) => {
      assistantEntry.available = Boolean(res.enabled && res.keyStored && res.canUse && !res.unavailableReason);
    })
    .catch(() => {
      assistantEntry.available = false;
    })
    .finally(() => {
      inflight = null;
    });
  return inflight;
}

/** Clears cached availability on sign-out. */
export function resetAssistantEntry(): void {
  assistantEntry.available = false;
}

/** Tells listeners (App.svelte) to re-check entry point availability after settings or key changes. */
export function notifyAssistantChanged(): void {
  window.dispatchEvent(new Event('wrendns:assistant-changed'));
}

/** Creates a conversation seeded with `initialRead` and navigates straight to it. */
export async function startAssistantFrom(initialRead: S['InitialReadRequest']): Promise<void> {
  const created = await api.createAssistantConversation({ initialRead });
  navigate('/assistant', { id: created.id });
}
