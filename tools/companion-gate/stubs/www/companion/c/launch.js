// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.19): the stub companion's launch page (section 7.14.11, step 2): a `tab`
// pre-session, then the shell route with the nonce. `stub=nometa` is a test switch only: it is
// passed on so the shell submits its form without the referrer meta (the BT-A10 control).

const q = new URLSearchParams(location.search);
const ret = window.gateSafeOrigin(q.get('return'), window.gateOrigins().launchOrigins);
const raw = q.get('route') || '/';
const route = window.gateSafeRoute(raw, '/t/a9-landed.html');
const nometa = q.get('stub') === 'nometa';
(async () => {
  if (!ret) {
    document.getElementById('status').textContent = 'CMDB refused to start (return_origin).';
    return;
  }
  const r = await fetch('pre-session', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ purpose: 'signin', mode: 'tab', return: ret, route }),
  });
  const a = await r.json();
  if (!r.ok) {
    document.getElementById('status').textContent = `CMDB refused to start (${a.code}).`;
    return;
  }
  if (!/^[A-Za-z0-9_-]{1,40}$/.test(String(a.companion_id)) || !/^[A-Za-z0-9_-]{22}$/.test(String(a.nonce))) {
    document.getElementById('status').textContent = 'CMDB refused to start (bad_pre_session).';
    return;
  }
  location.replace(`${ret}/#/c-launch/${a.companion_id}?nonce=${a.nonce}${nometa ? '&stub=nometa' : ''}`);
})();
