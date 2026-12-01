// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.19): the stub companion's embed entry (sections 7.6, 7.14.7, 7.14.9 S1):
// frame-origins, a `signin` pre-session, `hello` to each frame origin until `init`, then the
// ticket from `handoff` posted to its own server, then the checked route.

const status = (t) => (document.getElementById('status').textContent = t);
const raw = new URLSearchParams(location.search).get('route') || '/';
const route = window.gateCheckRoute(raw) ? raw : '/t/handoff-landed.html';

if (window.parent === window) {
  location.replace(route);
} else {
  (async () => {
    const fo = (await (await fetch('frame-origins', { cache: 'no-store' })).json()).frame_origins;
    const pr = await fetch('pre-session', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ purpose: 'signin', mode: 'frame' }),
    });
    if (!pr.ok) return status(`pre-session refused: ${(await pr.json()).code}`);
    const ps = await pr.json();
    const docId = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
    let parentOrigin = null;
    let n = 0;
    const hello = () => {
      if (parentOrigin || ++n > 20) return clearInterval(timer);
      for (const o of fo) parent.postMessage({ wrendns: 1, type: 'hello', contract: 1, doc: 'embed', doc_id: docId, nonce: ps.nonce }, o);
    };
    addEventListener('message', async (e) => {
      if (e.source !== window.parent || !fo.includes(e.origin)) return;
      if (parentOrigin && e.origin !== parentOrigin) return;
      const d = e.data;
      if (!d || d.wrendns !== 1 || d.doc_id !== docId) return;
      if (d.type === 'init') parentOrigin = e.origin;
      if (d.type === 'ticket_refused') status(`WrenDNS could not sign you in to CMDB (${d.code}).`);
      if (d.type === 'handoff' && d.request_id === null && parentOrigin) {
        const r = await fetch('handoff', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ticket: d.ticket }),
        });
        const a = await r.json();
        if (r.ok) return location.replace(route);
        parent.postMessage({ wrendns: 1, type: 'handoff_failed', doc_id: docId, request_id: null, code: a.code }, parentOrigin);
        status(`CMDB refused the sign-in (${a.code}).`);
      }
    });
    const timer = setInterval(hello, 500);
    hello();
  })();
}
