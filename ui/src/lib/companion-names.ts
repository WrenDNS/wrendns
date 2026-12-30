// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-917 (ADR-1237, T31.34) — the words and the small rules of the page for the DNS names that
// companions set themselves. Pure, so they are tested without a page.
import type { S } from './api';

/** A typed code as WrenDNS compares it, or `null` when it can't be one: any case, spaces and hyphens. */
export function cleanCode(typed: string): string | null {
  const c = typed
    .toUpperCase()
    .replace(/[\s\u2010-\u2015-]/g, '')
    .replace(/O/g, '0')
    .replace(/[IL]/g, '1');
  return /^[0-9A-HJKMNP-TV-Z]{8}$/.test(c) ? `${c.slice(0, 4)}-${c.slice(4)}` : null;
}

/** `m:ss` for the countdown. */
export const minutes = (secs: number) => `${Math.floor(secs / 60)}:${String(Math.floor(secs % 60)).padStart(2, '0')}`;

/** What a companion may be allowed to read, in words. */
export const READS: { id: string; short: string; label: string; what: string }[] = [
  {
    id: 'devices',
    short: 'devices of its clients',
    label: "The devices behind its own clients' addresses",
    what: 'It sends the address of a TV or phone and gets that device’s name, MAC and CMDB ID. It never gets a list of your devices.',
  },
  {
    id: 'home_assistant',
    short: 'Home Assistant',
    label: 'Where your Home Assistant is',
    what: 'It gets the name and address of your Home Assistant. It gets no other integration and no password.',
  },
];

type Grant = S['NameGrantInfo'];

/** The state of a companion as a short word with its tone, and a sentence. The word says it all: the colour only repeats it. */
export function stateOf(g: Grant): { word: string; tone: '' | 'ok' | 'warn' | 'bad'; text: string } {
  if (g.onHold) return { word: 'Confirm', tone: 'warn', text: 'It came back with a backup. Its names are answered, and it can’t change them until you confirm it.' };
  switch (g.state) {
    case 'unused':
      return { word: 'Approved', tone: '', text: 'It hasn’t set its names yet. It does so with its next call.' };
    case 'signed_off':
      return { word: 'Signed off', tone: '', text: 'It took its names back itself. They stay reserved for it.' };
    case 'silent':
      return { word: 'Not answered', tone: 'bad', text: 'It has been silent for 7 days, so its names aren’t answered. They stay reserved for it.' };
    case 'address_lost':
      return { word: 'Not answered', tone: 'bad', text: 'It is silent, and another device has its address now.' };
    case 'name_taken':
      return { word: 'Not answered', tone: 'bad', text: 'Something else in your network has one of its names now.' };
    default:
      return g.quiet
        ? { word: 'Silent', tone: 'warn', text: 'Its names are answered, but it hasn’t called for more than an hour.' }
        : { word: 'Answered', tone: 'ok', text: 'Its names are answered on every node.' };
  }
}

/** Whether something of the companion waits for the administrator. */
export const needsYou = (g: Grant) => g.onHold || !!g.waiting || !!g.conflict || !!g.findings?.length;

const FINDINGS: Record<string, string> = {
  new_machine: 'Another machine',
  key_changed: 'New key',
  address_lost: 'Address lost',
  name_taken: 'Name taken',
  in_use: 'Two copies',
};
export const findingName = (kind: string) => FINDINGS[kind] ?? 'Look at this';

/** What the form *Add companion* starts with for a menu entry. */
export type LinkDraft = { id: string; label: string; upstream: string; address: string };
