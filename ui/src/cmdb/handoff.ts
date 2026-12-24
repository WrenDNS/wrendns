// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: DSC-918 (T31.11c, T31.12; contract v1, docs/design/companion-plugins.md sections 7.14.7
// and 7.14.8, scenario S1) - the sign-in through WrenDNS from inside the node's pane. The embed
// document fetches `frame-origins`, asks its own server for a pre-session (a nonce bound to this
// browser), posts `hello {doc: "embed", nonce}` to each frame origin (never "*") every 500 ms until
// `init`, at most 20 times, takes the shell's `handoff {ticket}` and sends the ticket to its own
// server, which mints the session cookie. An application document posts `hello {doc: "app"}` (no
// nonce), mirrors `navigated`, accepts `route` messages, and can send `open_node` for device links.
import { ApiError, WELL_KNOWN, getJson, postJson } from './api';

export interface HandoffAnswer {
  source: string;
  name: string;
  sid: string;
  role: string;
  expires_at: string;
  route?: string;
}

let activeOrigin: string | null = null;
let activeDocId: string | null = null;

/** Embedded: the page is in a frame (only an allowed ancestor can frame it, by its CSP). */
export function isEmbedded(): boolean {
  return window.parent !== window;
}

/** The embed entry the node's pane loads first. */
export function isEmbedDoc(): boolean {
  return location.pathname === `${WELL_KNOWN}/embed`;
}

function docId(): string {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return btoa(String.fromCharCode(...b))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

async function frameOrigins(): Promise<string[]> {
  const fo = await getJson<{ frame_origins: string[] }>(`${WELL_KNOWN}/frame-origins`);
  return fo.frame_origins ?? [];
}

type Msg = {
  wrendns?: number;
  type?: string;
  doc_id?: string;
  ticket?: string;
  request_id?: string | null;
  code?: string;
  path?: string;
  query?: string;
};

/** Repeats `hello` until `init` comes from a frame origin; resolves with that origin. */
function helloUntilInit(origins: string[], hello: Record<string, unknown>, id: string, onMessage: (m: Msg, origin: string) => void): Promise<string> {
  return new Promise((resolve, reject) => {
    let initOrigin: string | null = null;
    let tries = 0;
    const post = () => {
      for (const o of origins) window.parent.postMessage({ wrendns: 1, ...hello, doc_id: id }, o);
    };
    const listener = (e: MessageEvent) => {
      if (e.source !== window.parent || !origins.includes(e.origin)) return;
      if (initOrigin && e.origin !== initOrigin) return;
      const m = e.data as Msg;
      if (!m || typeof m !== 'object' || m.wrendns !== 1 || m.doc_id !== id) return;
      if (m.type === 'init' && !initOrigin) {
        initOrigin = e.origin;
        clearInterval(timer);
        resolve(e.origin);
      }
      onMessage(m, e.origin);
    };
    window.addEventListener('message', listener);
    const timer = setInterval(() => {
      if (initOrigin) return;
      tries += 1;
      if (tries >= 20) {
        clearInterval(timer);
        window.removeEventListener('message', listener);
        reject(new ApiError(0, 'no_init', 'WrenDNS did not answer from its pane.'));
        return;
      }
      post();
    }, 500);
    post();
  });
}

/** The embed entry's sign-in: resolves once the companion holds a session for this browser. */
export async function frameSignin(onWaiting: () => void): Promise<HandoffAnswer> {
  const origins = await frameOrigins();
  if (!origins.length) {
    throw new ApiError(403, 'no_frame_origins', 'The CMDB knows no WrenDNS address to sign in through: pair it first.');
  }
  const ps = await postJson<{ nonce: string }>(`${WELL_KNOWN}/pre-session`, { purpose: 'signin', mode: 'frame' });
  const id = docId();
  return new Promise<HandoffAnswer>((resolve, reject) => {
    helloUntilInit(origins, { type: 'hello', contract: 1, doc: 'embed', nonce: ps.nonce }, id, (m) => {
      if (m.type === 'init') onWaiting();
      else if (m.type === 'handoff' && (m.request_id ?? null) === null && typeof m.ticket === 'string') {
        postJson<HandoffAnswer>(`${WELL_KNOWN}/handoff`, { ticket: m.ticket }).then(resolve, reject);
      } else if (m.type === 'ticket_refused') {
        reject(new ApiError(403, String(m.code ?? 'ticket_refused'), 'WrenDNS did not sign you in to the CMDB.'));
      }
    }).catch(reject);
  });
}

/** An embedded application document: `hello {doc: "app"}`, `navigated` on each route, and `route` listener. */
export async function announceApp(onRoute?: (path: string) => void): Promise<void> {
  if (!isEmbedded() || isEmbedDoc()) return;
  let origins: string[];
  try {
    origins = await frameOrigins();
  } catch {
    return;
  }
  if (!origins.length) return;
  const id = docId();
  let origin: string;
  try {
    origin = await helloUntilInit(origins, { type: 'hello', contract: 1, doc: 'app' }, id, (m) => {
      if (m.type === 'route' && typeof m.path === 'string' && onRoute) {
        onRoute(m.path);
      }
    });
  } catch {
    return;
  }
  activeOrigin = origin;
  activeDocId = id;
  const navigated = () =>
    window.parent.postMessage(
      { wrendns: 1, type: 'navigated', doc_id: id, path: location.hash.replace(/^#/, '') || '/', query: '', fragment: '', title: document.title.slice(0, 80) },
      origin,
    );
  navigated();
  window.addEventListener('hashchange', navigated);
}

/** Asks the WrenDNS shell to open a registry device panel (`#/clients?device=<id>`). */
export function openNodeDevice(deviceId: string): boolean {
  if (!isEmbedded() || !activeOrigin || !activeDocId) return false;
  window.parent.postMessage(
    { wrendns: 1, type: 'open_node', doc_id: activeDocId, route: 'device', params: { id: deviceId } },
    activeOrigin,
  );
  return true;
}
