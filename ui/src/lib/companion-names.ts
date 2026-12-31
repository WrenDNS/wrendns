// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-917 (ADR-1237, T31.34) — the words and the small rules of the page for the DNS names that
// companions set themselves. Pure, so they are tested without a page.
import type { S } from './api';

/** `m:ss` for the countdown. */
export const minutes = (secs: number) => `${Math.floor(secs / 60)}:${String(Math.floor(secs % 60)).padStart(2, '0')}`;

/** What a companion may be allowed to read, in words. What each means is in `ui-data.json`. */
export const READS: { id: string; short: string; label: string }[] = [
  { id: 'devices', short: 'devices of its clients', label: "the devices behind its own clients' addresses" },
  { id: 'home_assistant', short: 'Home Assistant', label: 'where your Home Assistant is' },
];

type Grant = S['NameGrantInfo'];

const WORDS: Record<string, [string, '' | 'ok' | 'warn' | 'bad']> = {
  on_hold: ['Confirm', 'warn'],
  unused: ['Approved', ''],
  signed_off: ['Signed off', ''],
  quiet: ['Silent', 'warn'],
  active: ['Answered', 'ok'],
};

/** The state of a companion: its key for the explanation, a short word, and a tone that only repeats the word. */
export function stateOf(g: Grant): { key: string; word: string; tone: string } {
  const key = g.onHold ? 'on_hold' : g.state === 'active' && g.quiet ? 'quiet' : g.state;
  const [word, tone] = WORDS[key] ?? ['Not answered', 'bad'];
  return { key, word, tone };
}

/** Whether something of the companion waits for the administrator. */
export const needsYou = (g: Grant) => g.onHold || !!g.waiting || !!g.conflict || !!g.findings?.length;

const FINDINGS: Record<string, string> = {
  new_machine: 'Another machine',
  key_changed: 'New key',
  address_lost: 'Address lost',
  name_taken: 'Name taken',
  in_use: 'Two copies',
  pair_lost: 'Addresses lost',
};
export const findingName = (kind: string) => FINDINGS[kind] ?? 'Look at this';

/** What the form *Add companion* starts with for a menu entry. */
export type LinkDraft = { id: string; label: string; upstream: string; address: string };
