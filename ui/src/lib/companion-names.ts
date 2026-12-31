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
export const needsYou = (g: Grant) =>
  g.onHold || !!g.waiting || !!g.conflict || !!g.findings?.length || !!g.certificate?.waitingKey || !!g.certificate?.newName;

const FINDINGS: Record<string, string> = {
  new_machine: 'Another machine',
  key_changed: 'New key',
  address_lost: 'Address lost',
  name_taken: 'Name taken',
  in_use: 'Two copies',
  pair_lost: 'Addresses lost',
};
export const findingName = (kind: string) => FINDINGS[kind] ?? 'Look at this';

/** What the form *Add companion* starts with for a menu entry. `port`: the companion said where it serves HTTPS. */
export type LinkDraft = { id: string; label: string; upstream: string; address: string; port?: number };

// REQ: API-918 (design companion-certificates, sections 8 and 10)
type Certificate = S['NameGrantCertificateInfo'];

/** "4 May" for an RFC 3339 time or Unix seconds. */
export const day = (t: string | number) => new Date(typeof t === 'number' ? t * 1000 : t).toLocaleDateString(undefined, { day: 'numeric', month: 'long' });

const WAITS: Record<string, string> = {
  not_set_up: 'waits: not set up',
  outside_zone: 'waits: no DNS provider',
  restored: 'waits: after a restore',
  name_changed: 'waits for you',
  admin: 'waits for you',
  limit: 'waits: weekly limit',
  dns: 'waits: DNS permission or provider',
  failed: 'the last order failed',
  queued: 'waits its turn',
};

/** The one line *Certificate* of a grant: a word, and a tone that only repeats it. */
export function certificateWord(c: Certificate): { word: string; tone: '' | 'ok' | 'warn' | 'bad' } {
  const w = (word: string, tone: '' | 'ok' | 'warn' | 'bad' = '') => ({ word, tone });
  if (c.beingRevoked) return w('being revoked', 'warn');
  if (!c.allowed || c.state === 'off') return w('off');
  if (c.waitingKey || c.newName) return w('waits for you', 'warn');
  if (c.state === 'ready') {
    if (c.notFetched) return w('not fetched yet', 'warn');
    return c.notAfter ? w(`valid until ${day(c.notAfter)}`, 'ok') : w('ready', 'ok');
  }
  if (c.state === 'ordering') return w('being ordered');
  if (c.state === 'request_needed') return w('waits for the companion');
  if (c.state === 'revoked') return w('revoked', 'warn');
  // Without a key to allow or refuse (returned above) nothing waits for the administrator: a key was refused, or the names aren't answered.
  if (c.reason === 'admin') return w('waiting', 'warn');
  return w(WAITS[c.reason ?? ''] ?? 'waiting', c.reason === 'queued' ? '' : 'warn');
}

/**
 * The server's sentence for an administrator, as lines: what to type into a shell (`az …`) apart, and the Markdown
 * marks of the other lines left out.
 */
export function detailLines(detail: string): { text: string; command: boolean }[] {
  return detail
    .split('\n')
    .filter((l) => l.trim() && !l.trim().startsWith('```'))
    .map((l) => {
      const command = /^\s*az /.test(l) || /^\s+--/.test(l);
      return { command, text: command ? l.trim() : l.replace(/^>\s?/, '').replace(/`/g, '').replace(/\*\*([^*]+)\*\*/g, '$1').replace(/(^|\s)\*(?!\.)([^*]+)\*/g, '$1$2') };
    });
}

/** Why the certificate box is off: the server's sentence, or ours for its reason. */
export function blockedText(offer: S['NameGrantCertificateOffer'], words: { private?: string; noProvider?: string; upgrade?: string } | undefined) {
  const ours = offer.blocked === 'no_provider' ? words?.noProvider : offer.blocked === 'domain_not_public' ? words?.private : words?.upgrade;
  return offer.blockedDetail ?? ours;
}

/** The most TLS pins of a menu entry. */
const MAX_PINS = 2;

/** Whether a menu entry can be checked by the approved name, beside the pin that it has. */
export function nameCheckOf(entry: { upstream?: string | null; origin: string; tlsPin?: string[] | null }, host: string): 'offer' | 'done' | 'other_address' | 'full' {
  let at = '';
  try {
    at = new URL(entry.upstream ?? entry.origin).hostname;
  } catch {
    // no address: it is another one
  }
  if (at.toLowerCase() !== host.toLowerCase()) return 'other_address';
  const pins = entry.tlsPin ?? ['webpki'];
  return pins.includes('webpki') ? 'done' : pins.length >= MAX_PINS ? 'full' : 'offer';
}
