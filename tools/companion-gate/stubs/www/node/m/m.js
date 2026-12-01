// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.19, BT26): the stage 2 opaque-frame probes for the M rows of section 4.2,
// served by the stub node under /c/m/ with the CSP `sandbox` header (no allow-same-origin), so
// Safari can rerun the measurements made on Playwright's WebKit build. Results go to the parent
// with targetOrigin '*' (an opaque document cannot name its parent's origin; test pages only).

const page = document.body.dataset.page;
const q = new URLSearchParams(location.search);
const run = q.get('run');
// The companion's origin: the query's value counts only if it is the bench's own companion origin
// (from the data block the stub put in this page); the value used is that block's string.
const OWN = JSON.parse(document.getElementById('gate-origins').textContent);
const comp = [OWN.origins.comp].find((o) => o === q.get('comp')) ?? null;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const toParent = (msg) => parent !== window && parent.postMessage({ gate: 1, ...msg }, '*');
function show(id, value, note = '') {
  const li = document.createElement('li');
  li.className = 'check info';
  li.dataset.id = id;
  li.dataset.value = JSON.stringify(value ?? null);
  li.dataset.verdict = 'info';
  li.textContent = `${id}: ${JSON.stringify(value ?? null)}${note ? `. ${note}` : ''}`;
  document.getElementById('checks').append(li);
}
const done = () => {
  document.getElementById('status').textContent = 'done';
  document.getElementById('status').dataset.done = '1';
};

async function probe() {
  const r = {};
  r.m2_self_origin = self.origin;
  try {
    void localStorage.length;
    r.m2_ls_refused = false;
  } catch {
    r.m2_ls_refused = true;
  }
  try {
    void document.cookie;
    r.m2_cookie_refused = false;
  } catch {
    r.m2_cookie_refused = true;
  }
  try {
    const req = indexedDB.open('m2');
    r.m2_idb_refused = await new Promise((res) => {
      req.onsuccess = () => res(false);
      req.onerror = () => res(true);
      setTimeout(() => res(true), 2000);
    });
  } catch {
    r.m2_idb_refused = true;
  }
  try {
    await fetch(`/api/v1/me?run=${run}&tag=m3-fetch`, { credentials: 'include', cache: 'no-store' });
    r.m3_readable = true;
  } catch {
    r.m3_readable = false;
  }
  if (comp) {
    await new Promise((res) => {
      const i = new Image();
      i.referrerPolicy = 'unsafe-url';
      i.onload = i.onerror = res;
      i.src = `${comp}/t/m8.png?run=${run}&tag=m8-img`;
      setTimeout(res, 3000);
    });
  }
  try {
    history.pushState(null, '', '/c/m/moved?x=1');
    r.m1_push_path = location.pathname === '/c/m/moved';
  } catch (e) {
    r.m1_push_path = false;
    r.m1_push_error = `${e.name}: ${e.message}`;
  }
  try {
    history.pushState(null, '', '?q=1#h');
    r.m1_push_qh = true;
  } catch {
    r.m1_push_qh = false;
  }
  for (const [k, v] of Object.entries(r)) show(k, v);
  toParent({ type: 'result-set', results: r });
}

async function m4() {
  // This document's own CSP adds connect-src 'self' (the stub sends it for m4.html only).
  // no-cors: the request is cross-origin from the opaque document, so only CSP can stop it.
  let ok;
  try {
    await fetch('/c/m/data.json', { cache: 'no-store', mode: 'no-cors' });
    ok = true;
  } catch {
    ok = false;
  }
  show('m4.connect_src_self_fetch_allowed', ok);
  toParent({ type: 'result-set', results: { fetch_ok: ok } });
}

function m7() {
  const b = document.createElement('button');
  b.id = 'm7-open';
  b.textContent = 'Open escaped popup';
  b.addEventListener('click', () => comp && window.open(`${comp}/t/m7-popup.html?run=${run}`, '_blank'));
  document.getElementById('ui').append(b);
}

async function m10() {
  const t = [];
  for (let i = 0; i < 6; i++) t.push(fetch(`/c/m/slow?ms=5000&i=${i}&run=${run}`, { cache: 'no-store' }).catch(() => null));
  await sleep(400);
  toParent({ type: 'ready' });
  await Promise.all(t);
  toParent({ type: 'slow-done' });
}

async function topDoc() {
  // M6: a companion document opened at top level, with and without the sandbox header.
  show('m6.self_origin', self.origin);
  let read = false;
  try {
    const r = await fetch('/api/v1/me', { credentials: 'include', cache: 'no-store' });
    read = r.ok ? (await r.json()).name || true : `status ${r.status}`;
  } catch (e) {
    read = `refused (${e.name})`;
  }
  show('m6.reads_the_node_api_as_the_user', read, page === 'top' ? 'measured: refused with the sandbox header' : 'measured: a takeover without it');
}

const run1 = { probe, m4, m7, m10, top: topDoc, 'top-nosandbox': topDoc }[page];
if (run1) Promise.resolve(run1()).finally(done);
