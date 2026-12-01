// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.19): the stub companion's probe pages. Each page (`/t/<case>.html`) runs one
// probe and posts its results to the shell with the shell's exact origin as targetOrigin; pages
// that run outside the frame (popups, tabs) report to the companion's server, and the probe in
// the frame forwards those reports.

const $ = (s) => document.querySelector(s);
const name = document.body.dataset.case;
const q = new URLSearchParams(location.search);
const run = q.get('run');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let CFG;
// The bench's own origins, from the script the stub serves (`/gate-origins.js`).
const OWN = window.GATE_ORIGINS;
let parentOrigin = null;

function check(id, value, expected, note = '') {
  const li = document.createElement('li');
  const verdict = expected === undefined ? 'info' : JSON.stringify(value) === JSON.stringify(expected) ? 'pass' : 'differs';
  li.className = `check ${verdict}`;
  li.dataset.id = id;
  li.dataset.value = JSON.stringify(value ?? null);
  li.dataset.expected = expected === undefined ? '' : JSON.stringify(expected);
  li.dataset.verdict = verdict;
  li.textContent = `${id}: ${JSON.stringify(value ?? null)}${expected === undefined ? ' (recorded)' : ` (design: ${JSON.stringify(expected)}) ${verdict.toUpperCase()}`}${note ? `. ${note}` : ''}`;
  $('#checks').append(li);
}
function say(text) {
  const p = document.createElement('p');
  p.textContent = text;
  $('#ui').append(p);
}
function button(id, label, onclick) {
  const b = document.createElement('button');
  b.id = id;
  b.textContent = label;
  b.addEventListener('click', onclick);
  $('#ui').append(b);
  return b;
}
function finish(t = 'done') {
  $('#status').textContent = t;
  if (t === 'done') $('#status').dataset.done = '1';
}
const toParent = (msg, target = parentOrigin) => target && parent !== window && parent.postMessage({ gate: 1, ...msg }, target);
const getLog = async () => (await fetch(`/t/log?run=${run}`, { cache: 'no-store' })).json();
async function report(key, value) {
  await fetch(`/t/report?run=${run}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ key, value }) });
  check(key, value);
}
function forward(prefix) {
  const sent = new Set();
  setInterval(async () => {
    for (const e of await getLog()) {
      if (e.tag === 'report' && e.report.key.startsWith(prefix) && !sent.has(e.report.key)) {
        sent.add(e.report.key);
        toParent({ type: 'report', key: e.report.key, value: e.report.value });
      }
    }
  }, 500);
}

const CASES = {
  async 'a1-set'() {
    let stored;
    try {
      localStorage.setItem('bt-a1', run);
      stored = localStorage.getItem('bt-a1') === run;
    } catch (e) {
      stored = `error ${e.name}`;
    }
    check('bt-a1.direct_visit_storage_written', stored, true);
    // The link back goes only to one of the bench's own shell origins (rebuilt from the allow-list).
    const backUrl = (() => {
      try {
        return new URL(q.get('back') || '');
      } catch {
        return null;
      }
    })();
    const shellOrigin = backUrl && [OWN.origins.ss, OWN.origins.xs].find((o) => o === backUrl.origin);
    if (shellOrigin) {
      const a = document.createElement('a');
      a.id = 'back';
      a.href = shellOrigin + backUrl.pathname + backUrl.search + backUrl.hash;
      a.textContent = 'Back to WrenDNS';
      $('#ui').append(a);
    }
  },
  async 'a1-probe'() {
    const nav = (await getLog()).filter((e) => e.path === '/t/a1-probe.html').pop();
    const echo = await (await fetch(`/t/echo?run=${run}&tag=a1-fetch`, { cache: 'no-store' })).json();
    let stor;
    try {
      stor = localStorage.getItem('bt-a1');
    } catch (e) {
      stor = `error ${e.name}`;
    }
    const results = {
      nav_cookie: nav ? nav.cookies['__Host-cmdb_a1'] === run : null,
      fetch_cookie: echo.cookies['__Host-cmdb_a1'] === run,
      storage_same: stor === run,
      storage_value: stor,
      nav_sec_fetch_site: nav ? nav.secFetchSite : null,
    };
    for (const [k, v] of Object.entries(results)) check(k, v);
    toParent({ type: 'result-set', results });
  },
  async a2() {
    const r = {};
    try {
      history.pushState({ s: 1 }, '', '/t/a2-moved/one?x=1');
      r.push_path_ok = location.pathname === '/t/a2-moved/one';
    } catch (e) {
      r.push_path_ok = false;
      r.push_error = `${e.name}: ${e.message}`;
    }
    try {
      history.replaceState({ s: 2 }, '', '/t/a2-moved/two?q=1');
      r.replace_path_ok = location.pathname === '/t/a2-moved/two';
    } catch (e) {
      r.replace_path_ok = false;
      r.replace_error = `${e.name}: ${e.message}`;
    }
    try {
      history.pushState({ s: 3 }, '', '?q=2#h');
      r.push_query_hash_ok = location.search === '?q=2' && location.hash === '#h';
    } catch (e) {
      r.push_query_hash_ok = false;
      r.push_qh_error = `${e.name}: ${e.message}`;
    }
    const pop = new Promise((res) => {
      addEventListener('popstate', () => res(true), { once: true });
      setTimeout(() => res(false), 3000);
    });
    history.back();
    r.back_popstate = await pop;
    r.back_location = location.pathname + location.search;
    for (const [k, v] of Object.entries(r)) check(k, v);
    toParent({ type: 'result-set', results: r });
  },
  async a3() {
    let note = 'no exception';
    try {
      top.location.href = `${CFG.origins.comp}/t/a3-gone.html?run=${run}`;
    } catch (e) {
      note = `threw ${e.name}`;
    }
    toParent({ type: 'result-set', results: { top_nav: note } });
    forward('a3-');
    // The same attempt with user activation: Firefox refuses a top navigation without a gesture
    // from any cross-origin frame, so only a click shows what the sandbox itself does. Each
    // control tells the shell first, then tries; a3-gone.html records a success.
    const gone = (via) => `${CFG.origins.comp}/t/a3-gone.html?run=${run}&via=${via}`;
    const tried = (via, extra = {}) => toParent({ type: 'top-try', via, ...extra });
    button('top-script', 'Leave by script', () => {
      tried('script');
      try {
        top.location.href = gone('script');
      } catch (e) {
        tried('script-error', { error: e.name });
      }
    });
    const a = document.createElement('a');
    a.id = 'top-link';
    a.className = 'button';
    a.href = gone('link');
    a.target = '_top';
    a.textContent = 'Leave by link';
    a.addEventListener('click', () => tried('link'));
    $('#ui').append(a);
    const form = document.createElement('form');
    form.id = 'top-form';
    form.method = 'GET';
    form.action = `${CFG.origins.comp}/t/a3-gone.html`;
    form.target = '_top';
    for (const [k, v] of [['run', run], ['via', 'form']]) {
      const i = document.createElement('input');
      i.type = 'hidden';
      i.name = k;
      i.value = v;
      form.append(i);
    }
    const sb = document.createElement('button');
    sb.id = 'top-form-submit';
    sb.textContent = 'Leave by form';
    form.append(sb);
    form.addEventListener('submit', () => tried('form'));
    $('#ui').append(form);
    button('open-popup', 'Open a popup', () => window.open(`${CFG.origins.comp}/t/a3-popup.html?run=${run}`, '_blank'));
  },
  async 'a3-popup'() {
    const v = { opener_null: window.opener === null };
    if (window.opener) {
      try {
        window.opener.top.location.href = `${CFG.origins.comp}/t/a3-gone.html?run=${run}&from=popup`;
        v.attempt = 'navigation of the shell tab did not throw';
      } catch (e) {
        v.attempt = `navigation of the shell tab threw ${e.name}`;
      }
    }
    await report('a3-popup', v);
    say('You can close this tab.');
  },
  async 'a3-gone'() {
    check('bt-a3.the_shell_tab_was_navigated_away', true, false);
    // BT-A3 goes on after this: the shell keeps its lines and the step reached on the stub server
    // under the run, and this page's load told the server which step left. Safari (macOS and the
    // iOS simulator, 2026-12-01) blocked every way back into this tab ("Navigation was blocked by
    // Cross-Origin-Opener-Policy"), so the person opens the shell's address in a NEW tab, typed
    // or pasted: a tab opened by a link from this page may carry the same block.
    const from = q.get('via') || q.get('from');
    if (['script', 'link', 'form', 'popup'].includes(from) && /^[A-Za-z0-9_-]{1,40}$/.test(run || '')) {
      const url = `${OWN.origins.ss}/?case=bt-a3&run=${run}`;
      say('To go on with BT-A3, open this address in a NEW tab (type or paste it; do not follow a link from this page):');
      const code = document.createElement('code');
      code.id = 'a3-resume-url';
      code.textContent = url;
      $('#ui').append(code);
      say('The test goes on there with the remaining steps. Going back in this tab may work in other browsers:');
      const a = document.createElement('a');
      a.id = 'back-to-a3';
      a.href = url;
      a.textContent = 'Back to BT-A3 in this tab';
      $('#ui').append(a);
      // Optional: does this tab carry the frame's sandbox (no allow-modals)? A sandboxed tab
      // returns false from confirm() at once, with no dialog. Recorded, not asserted.
      button('a3-gone-confirm', 'Optional: check whether this tab is sandboxed (press OK if a dialog shows)', () => {
        const t0 = performance.now();
        let r;
        try {
          r = confirm('BT-A3: press OK');
        } catch (e) {
          r = `threw ${e.name}`;
        }
        check('bt-a3.gone_tab_confirm_returned', r, undefined, `${Math.round(performance.now() - t0)} ms; false with no dialog means this tab kept the frame's sandbox`);
      });
    }
  },
  async 'm7-popup'() {
    const v = { opener_null: window.opener === null };
    if (window.opener) {
      try {
        window.opener.top.location.href = `${CFG.origins.comp}/t/a3-gone.html?run=${run}&from=m7`;
        v.attempt = 'navigation of the shell tab did not throw';
      } catch (e) {
        v.attempt = `navigation of the shell tab threw ${e.name}`;
      }
    }
    await report('m7-popup', v);
    say('You can close this tab.');
  },
  async a4() {
    const t = [];
    for (let i = 0; i < 6; i++) t.push(fetch(`/t/slow?ms=5000&i=${i}&run=${run}`, { cache: 'no-store' }).catch(() => null));
    await sleep(400);
    toParent({ type: 'ready' });
    await Promise.all(t);
    toParent({ type: 'slow-done' });
  },
  async a5() {
    toParent({ type: 'loaded' });
    let frameable = false;
    addEventListener('message', (e) => {
      if (e.data && e.data.type === 'node-framed') frameable = true;
    });
    const f = document.createElement('iframe');
    f.src = `${CFG.nodeOrigin}/?case=framed-probe`;
    $('#ui').append(f);
    await sleep(3000);
    check('node_frameable', frameable);
    toParent({ type: 'result-set', results: { node_frameable: frameable } });
  },
  async a6() {
    addEventListener('message', (e) => {
      if (e.source === parent && e.origin === parentOrigin && e.data && e.data.type === 'go') {
        // The message only says "go": the target is the bench's own hostile sibling page, built here.
        location.href = `${OWN.origins.evil}/t/a6-evil.html?run=${encodeURIComponent(run)}&parent=${encodeURIComponent(parentOrigin)}`;
      }
    });
    toParent({ type: 'loaded' });
  },
  async 'a6-evil'() {
    const got = [];
    addEventListener('message', (e) => got.push(e.data && e.data.type ? e.data.type : '?'));
    toParent({ type: 'evil-loaded' });
    await sleep(2500);
    check('received', got);
    toParent({ type: 'result-set', results: { received: got } });
  },
  async a7() {
    const N = CFG.nodeOrigin;
    await fetch(`${N}/api/v1/me?run=${run}&tag=a7-get`, { credentials: 'include', mode: 'no-cors', cache: 'no-store' }).catch(() => null);
    await fetch(`${N}/api/v1/stub-write?run=${run}&tag=a7-post`, { method: 'POST', credentials: 'include', mode: 'no-cors', body: 'x' }).catch(() => null);
    document.cookie = `wrendns_session=planted-js-${run}; Domain=${CFG.home}; Path=/; Secure; SameSite=Lax`;
    document.cookie = `__Host-wrendns_session=planted-jshost-${run}; Domain=${CFG.home}; Path=/; Secure`;
    await fetch(`/t/plant?run=${run}`, { method: 'POST' });
    const results = { js_host_prefixed_visible: document.cookie.includes('planted-jshost-') };
    check('js_host_prefixed_visible', results.js_host_prefixed_visible);
    toParent({ type: 'result-set', results });
  },
  async 'a7-alone'() {
    // BT-A7 signed out: only the planted old-name cookie, by script and by a header.
    document.cookie = `wrendns_session=planted-js-${run}; Domain=${CFG.home}; Path=/; Secure; SameSite=Lax`;
    await fetch(`/t/plant?run=${run}`, { method: 'POST' });
    toParent({ type: 'planted' });
  },
  async a8() {
    let bytes = 0;
    for (let i = 0; i < 40; i++) {
      const v = `${i}`.padEnd(480, 'x');
      document.cookie = `flood${i}=${v}; Domain=${CFG.home}; Path=/; Secure`;
      bytes += v.length + 8;
    }
    check('flood_bytes', bytes);
    addEventListener('message', (e) => {
      if (e.source !== parent || e.origin !== parentOrigin || !e.data || e.data.type !== 'unflood') return;
      for (let i = 0; i < 40; i++) document.cookie = `flood${i}=; Domain=${CFG.home}; Path=/; Secure; Max-Age=0`;
      toParent({ type: 'unflooded' });
    });
    toParent({ type: 'flooded', bytes });
  },
  async 'a9-landed'() {
    const s = await (await fetch('/.well-known/wrendns-companion/v1/session', { cache: 'no-store' })).json();
    check('bt-a9.landed_with_wrendns_session', s.source, 'wrendns', s.name ? `as ${s.name}` : '');
  },
  async a11() {
    const nav = (await getLog()).filter((e) => e.path === '/t/a11.html').pop();
    const wrong = parentOrigin === CFG.origins.ss ? CFG.origins.xs : CFG.origins.ss;
    parent.postMessage({ gate: 1, type: 'wrong' }, wrong);
    toParent({ type: 'right' });
    const results = { sec_fetch_dest: nav ? nav.secFetchDest : null };
    check('sec_fetch_dest', results.sec_fetch_dest);
    toParent({ type: 'result-set', results });
  },
  async a12() {
    await fetch(`/t/plant?run=${run}&which=a12`, { method: 'POST' });
    toParent({ type: 'planted' });
  },
  async a13() {
    forward('a13-');
    const tab = (via) => `${CFG.origins.comp}/t/a13-tab.html?run=${run}&via=${via}`;
    button('via-open', '1. Open a tab with window.open', () => window.open(tab('open'), '_blank'));
    const a = document.createElement('a');
    a.id = 'via-link';
    a.className = 'button';
    a.href = tab('link');
    a.target = '_blank';
    a.textContent = '2. Open a tab with a link';
    $('#ui').append(a);
    button('via-shell', '3. Ask WrenDNS to open a tab (open_tab)', () =>
      parent.postMessage({ wrendns: 1, type: 'open_tab', doc_id: 'a13', path: '/t/a13-tab.html', query: `run=${run}&via=shell`, fragment: '' }, parentOrigin),
    );
    toParent({ type: 'loaded' });
  },
  async 'a13-tab'() {
    await sleep(300);
    const t0 = performance.now();
    let r;
    try {
      r = confirm('BT-A13: press OK');
    } catch (e) {
      r = `threw ${e.name}`;
    }
    await report(`a13-${q.get('via')}`, { confirm_returned: r, ms: Math.round(performance.now() - t0) });
    say(r === true ? 'A dialog was shown: this tab is not sandboxed.' : 'No dialog: this tab keeps the sandbox.');
  },
  async bt29() {
    const r = { beforeprint: false };
    addEventListener('beforeprint', () => (r.beforeprint = true));
    alert('BT29: alert (should not show)');
    r.confirm_returned = confirm('BT29: confirm (should not show)');
    r.prompt_returned = prompt('BT29: prompt (should not show)', 'd');
    try {
      print();
    } catch (e) {
      r.print_error = `threw ${e.name}`;
    }
    await sleep(800);
    const d = document.createElement('dialog');
    d.textContent = 'BT29: an in-page modal dialog';
    document.body.append(d);
    try {
      d.showModal();
      r.showmodal_open = d.open && d.matches(':modal');
      d.close();
    } catch (e) {
      r.showmodal_open = `threw ${e.name}`;
    }
    for (const [k, v] of Object.entries(r)) check(k, v);
    toParent({ type: 'result-set', results: r });
  },
  async 'handoff-landed'() {
    // An application document after the handoff (section 7.14.7): hello {doc: "app"} until init.
    const docId = `app${Math.random().toString(36).slice(2)}`;
    let inited = false;
    addEventListener('message', (e) => {
      if (e.source === parent && e.origin === parentOrigin && e.data && e.data.wrendns === 1 && e.data.type === 'init' && e.data.doc_id === docId) inited = true;
    });
    for (let i = 0; i < 20 && !inited; i++) {
      parent.postMessage({ wrendns: 1, type: 'hello', contract: 1, doc: 'app', doc_id: docId }, parentOrigin);
      await sleep(500);
    }
    parent.postMessage({ wrendns: 1, type: 'navigated', doc_id: docId, path: location.pathname, query: '', fragment: '', title: 'Landed' }, parentOrigin);
    const s = await (await fetch('/.well-known/wrendns-companion/v1/session', { cache: 'no-store' })).json();
    check('session', `${s.source}:${s.name || ''}`);
    toParent({ type: 'result-set', results: { source: s.source, name: s.name || null, init: inited } });
  },
  async 'a2-moved'() {},
};

(async () => {
  CFG = await (await fetch('/t/config', { cache: 'no-store' })).json();
  const p = q.get('parent');
  if (p && [CFG.origins.ss, CFG.origins.xs].includes(p)) parentOrigin = p;
  const c = CASES[name];
  if (c) {
    try {
      await c();
    } catch (e) {
      check('error', String(e));
    }
  }
  finish();
})();
