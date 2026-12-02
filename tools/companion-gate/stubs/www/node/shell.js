// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.19): the stub shell. It draws the companion frame as section 7.5 plans it
// (sandbox, allow, referrer policy), runs the shell's side of the handoff (sections 7.6, 7.14.8,
// 7.14.9 S1) and the new-tab launch view (7.14.11), and runs one browser test per `?case=`.
// Each result is a list item: its value, what the design expects, and PASS or DIFFERS.

const $ = (s) => document.querySelector(s);
const params = new URLSearchParams(location.search);
const caseName = params.get('case') || '';
let run = params.get('run');
if (caseName && !run) {
  run = 'r' + Math.random().toString(36).slice(2, 10);
  params.set('run', run);
  history.replaceState(null, '', `${location.pathname}?${params}${location.hash}`);
}
const enc = encodeURIComponent;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let CFG;
let C; // the companion's origin

// ---- results -----------------------------------------------------------------------------
function check(id, value, expected, note = '') {
  const li = document.createElement('li');
  const verdict = expected === undefined ? 'info' : JSON.stringify(value) === JSON.stringify(expected) ? 'pass' : 'differs';
  li.className = `check ${verdict}`;
  li.dataset.id = id;
  li.dataset.value = JSON.stringify(value ?? null);
  li.dataset.expected = expected === undefined ? '' : JSON.stringify(expected);
  li.dataset.verdict = verdict;
  li.textContent =
    `${id}: ${JSON.stringify(value ?? null)}` +
    (expected === undefined ? ' (recorded)' : ` (design: ${JSON.stringify(expected)}) ${verdict.toUpperCase()}`) +
    (note ? `. ${note}` : '');
  $('#checks').append(li);
}
// Text and elements only: `say` takes strings (shown as text) and nodes made by `bold` and `link`.
function say(...parts) {
  const p = document.createElement('p');
  p.append(...parts);
  $('#ui').append(p);
  return p;
}
const bold = (text) => {
  const b = document.createElement('b');
  b.textContent = text;
  return b;
};
// The bench's own origins, from the script the stub serves (`/gate-origins.js`).
const OWN = window.GATE_ORIGINS;
const OWN_ORIGINS = [location.origin, ...Object.values(OWN.origins)];
// A link to this shell or to one of the bench's own origins; any other target becomes `#`.
function link(attrs, href, text) {
  const a = document.createElement('a');
  let u = null;
  try {
    u = new URL(href, location.origin);
  } catch {
    u = null;
  }
  const origin = u && OWN_ORIGINS.find((o) => o === u.origin);
  a.href = origin ? origin + u.pathname + u.search + u.hash : '#';
  for (const [k, v] of Object.entries(attrs)) a.setAttribute(k, v);
  a.textContent = text;
  return a;
}
function button(id, label, onclick) {
  const b = document.createElement('button');
  b.id = id;
  b.textContent = label;
  b.addEventListener('click', onclick);
  $('#ui').append(b);
  return b;
}
function finish(text = 'done') {
  $('#status').textContent = text;
  if (text === 'done') $('#status').dataset.done = '1';
}

// ---- messages ----------------------------------------------------------------------------
const inbox = [];
const waiters = new Set();
addEventListener('message', (e) => {
  const m = { source: e.source, origin: e.origin, data: e.data };
  for (const w of waiters) {
    if (w.pred(m)) {
      waiters.delete(w);
      w.resolve(m);
      return;
    }
  }
  inbox.push(m);
});
function waitMsg(pred, ms) {
  const i = inbox.findIndex(pred);
  if (i >= 0) return Promise.resolve(inbox.splice(i, 1)[0]);
  return new Promise((resolve) => {
    const w = {
      pred,
      resolve: (m) => {
        clearTimeout(t);
        resolve(m);
      },
    };
    const t = setTimeout(() => {
      waiters.delete(w);
      resolve(null);
    }, ms);
    waiters.add(w);
  });
}
const gateMsg = (f, origin, type) => (m) =>
  m.source === f.contentWindow && m.origin === origin && m.data && m.data.gate === 1 && m.data.type === type;

// ---- the frame (section 7.5) ---------------------------------------------------------------
function frame(url, title = 'CMDB') {
  const f = document.createElement('iframe');
  f.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-forms allow-popups allow-downloads');
  f.setAttribute('allow', 'clipboard-write');
  f.setAttribute('referrerpolicy', 'no-referrer');
  f.title = title;
  f.src = url;
  $('#pane').append(f);
  return f;
}
const probe = (name, extra = '') => `${C}/t/${name}.html?run=${run}&parent=${enc(location.origin)}${extra}`;

async function me() {
  const r = await fetch('/api/v1/me', { cache: 'no-store' });
  return r.ok ? r.json() : null;
}
async function nodeLog() {
  return (await fetch(`/stub/log?run=${run}`, { cache: 'no-store' })).json();
}
function signInForm() {
  const f = document.createElement('form');
  f.method = 'POST';
  f.action = '/stub-login';
  const n = document.createElement('input');
  n.type = 'hidden';
  n.name = 'next';
  n.value = location.pathname + location.search + location.hash;
  const b = document.createElement('button');
  b.id = 'sign-in';
  b.textContent = 'Sign in to the stub node as alice';
  f.append(n, b);
  $('#ui').append(f);
}

// ---- the shell's side of the handoff (sections 7.14.8 and 7.14.9 S1) ----------------------
function shellProtocol(f, who) {
  const inited = new Set();
  const state = { navigated: null, failed: null };
  addEventListener('message', async (e) => {
    if (e.source !== f.contentWindow || e.origin !== C) return;
    const d = e.data;
    if (!d || d.wrendns !== 1 || typeof d.doc_id !== 'string') return;
    if (d.type === 'hello') {
      const first = !inited.has(d.doc_id);
      inited.add(d.doc_id);
      f.contentWindow.postMessage(
        {
          wrendns: 1, type: 'init', doc_id: d.doc_id, contract: 1, companion: 'cmdb', label: 'CMDB', node: 'pi-01', via: 'lan',
          route: { path: '/', query: '', fragment: '' }, route_from: d.doc === 'embed' ? 'load' : 'frame',
          theme: { scheme: 'light', tokens: {} }, locale: 'en',
        },
        C,
      );
      if (first && d.doc === 'embed' && typeof d.nonce === 'string') {
        const r = await fetch('/api/v1/companions/cmdb/ticket', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': who.csrf },
          body: JSON.stringify({ nonce: d.nonce, purpose: 'signin' }),
        });
        const a = await r.json();
        if (r.ok) f.contentWindow.postMessage({ wrendns: 1, type: 'handoff', doc_id: d.doc_id, ticket: a.ticket, request_id: null }, C);
        else f.contentWindow.postMessage({ wrendns: 1, type: 'ticket_refused', doc_id: d.doc_id, request_id: null, code: 'internal' }, C);
      }
    }
    if (d.type === 'navigated') state.navigated = d.path;
    if (d.type === 'handoff_failed') state.failed = d.code;
    if (d.type === 'open_tab' && typeof d.path === 'string' && d.path.startsWith('/') && !d.path.startsWith('//')) {
      // Section 7.14.7: the shell opens the companion's own address in a normal tab.
      // Only the stub's own tab page is opened, with the two query values it uses, checked.
      const page = ['/t/a13-tab.html'].find((p) => p === d.path);
      const sp = new URLSearchParams(typeof d.query === 'string' ? d.query : '');
      const keep = new URLSearchParams();
      for (const k of ['run', 'via']) if (/^[A-Za-z0-9_-]{1,40}$/.test(sp.get(k) || '')) keep.set(k, sp.get(k));
      if (page) window.open(`${C}${page}${keep.size ? `?${keep}` : ''}`, '_blank', 'noopener');
    }
  });
  return state;
}

// ---- the cases -----------------------------------------------------------------------------
const CASES = {
  'bt-a1': {
    title: 'BT-A1: the companion cookie and storage in a same-site frame (SS)',
    origin: 'ss',
    async run() {
      if (params.get('prepared') !== '1') return a1Prepare();
      const f = frame(probe('a1-probe'));
      const m = await waitMsg(gateMsg(f, C, 'result-set'), 15000);
      if (!m) return check('bt-a1.ss.frame_answered', false, true);
      const r = m.data.results;
      check('bt-a1.ss.cookie_sent_on_frame_navigation', r.nav_cookie, true);
      check('bt-a1.ss.cookie_sent_on_frame_fetch', r.fetch_cookie, true);
      check('bt-a1.ss.local_storage_same_as_direct_visit', r.storage_same, true, `read ${JSON.stringify(r.storage_value)}`);
      check('bt-a1.ss.frame_navigation_sec_fetch_site', r.nav_sec_fetch_site);
      say('Next: ', link({ id: 'next' }, `${CFG.origins.xs}/?case=bt-a1-xs&run=${run}&prepared=1`, `the same test from the cross-site shell (${CFG.origins.xs})`));
    },
  },
  'bt-a1-xs': {
    title: 'BT-A1: the companion cookie in a cross-site frame (XS)',
    origin: 'xs',
    async run() {
      if (params.get('prepared') !== '1') return a1Prepare();
      const f = frame(probe('a1-probe'));
      const m = await waitMsg(gateMsg(f, C, 'result-set'), 15000);
      if (!m) return check('bt-a1.xs.frame_answered', false, true);
      const r = m.data.results;
      check('bt-a1.xs.cookie_sent_on_frame_navigation', r.nav_cookie, false);
      check('bt-a1.xs.cookie_sent_on_frame_fetch', r.fetch_cookie, false);
      check('bt-a1.xs.local_storage_same_as_direct_visit', r.storage_same, undefined, `read ${JSON.stringify(r.storage_value)}`);
    },
  },
  'bt-a2': {
    title: 'BT-A2: path routing in a frame sandboxed with allow-same-origin (SS)',
    origin: 'ss',
    async run() {
      const start = location.href;
      const f = frame(probe('a2'));
      const m = await waitMsg(gateMsg(f, C, 'result-set'), 15000);
      if (!m) return check('bt-a2.frame_answered', false, true);
      const r = m.data.results;
      check('bt-a2.push_state_to_another_path', r.push_path_ok, true, r.push_error || '');
      check('bt-a2.replace_state_to_another_path', r.replace_path_ok, true, r.replace_error || '');
      check('bt-a2.push_state_query_and_hash', r.push_query_hash_ok, true, r.push_qh_error || '');
      check('bt-a2.back_fires_popstate_in_frame', r.back_popstate, true);
      check('bt-a2.back_location_in_frame', r.back_location, '/t/a2-moved/two?q=1');
      await sleep(1000);
      check('bt-a2.top_page_unchanged', location.href === start, true);
    },
  },
  'bt-a3': {
    title: 'BT-A3: no top navigation, and no opener into the shell from a popup (SS, COOP same-origin)',
    origin: 'ss',
    async run() {
      // A click step can take this tab away (Safari's normal window did, for the link and the
      // form, on macOS and on the iOS simulator, 2026-12-01). Safari then blocked every way back
      // into that tab ("Navigation was blocked by Cross-Origin-Opener-Policy"), so the lines so
      // far and the step reached are kept on the stub server under the run (`/stub/a3-state`,
      // same-origin), not in this tab. Opening `/?case=bt-a3&run=<run>` in a NEW tab (or coming
      // back in this one, where the browser allows it) goes on with the remaining steps. The
      // companion's a3-gone page load also tells the server which step left (`gone`). The lines
      // keep their names; the step that took the tab away is recorded as DIFFERS on the way back.
      const stateUrl = `/stub/a3-state?run=${enc(run)}`;
      let st = null;
      try {
        const r = await fetch(stateUrl, { cache: 'no-store' });
        st = r.ok ? await r.json() : null;
      } catch {
        st = null;
      }
      if (!st || !Array.isArray(st.lines) || !Array.isArray(st.done)) st = { lines: [], done: [], pending: null, gone: [] };
      let seq = Number.isInteger(st.seq) ? st.seq : 0;
      // keepalive: the write that marks a step as pending races the navigation that takes the tab.
      const post = (data) => {
        seq += 1;
        return fetch(stateUrl, {
          method: 'POST',
          keepalive: true,
          cache: 'no-store',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ seq, ...data }),
        }).catch(() => null);
      };
      const save = () => post({ lines: st.lines, done: st.done, pending: st.pending });
      const drop = () => post({ clear: true });
      const rec = (id, value, expected, note = '') => {
        check(id, value, expected, note);
        st.lines.push([id, value, expected, note]);
        save();
      };
      // A page restored from the back-forward cache would go on with its old timers and read the
      // old address as "stayed": load it again instead, so the stored state decides.
      addEventListener('pageshow', (e) => e.persisted && location.reload());
      let left = false;
      addEventListener('pagehide', () => (left = true));
      const STEPS = [
        ['script', 'Leave by script', 7],
        ['link', 'Leave by link', 8],
        ['form', 'Leave by form', 9],
        ['popup', 'Open a popup', 10],
      ];
      const lineOf = (via) => (via === 'popup' ? 'bt-a3.popup_cannot_navigate_shell' : `bt-a3.frame_cannot_navigate_top_on_click_${via}`);
      // The step the stub saw leave (its a3-gone page was loaded for this run), when the shell's
      // own write of `pending` did not arrive before the tab was taken.
      if (!st.pending && Array.isArray(st.gone)) st.pending = STEPS.map(([via]) => via).find((via) => st.gone.includes(via) && !st.done.includes(via)) ?? null;
      const resuming = st.lines.length > 0 || st.pending !== null;
      if (resuming) {
        for (const [id, value, expected, note] of st.lines) check(id, value, expected, note);
        if (st.pending) {
          rec(lineOf(st.pending), false, true, 'the shell tab was navigated away; the test went on from the run kept on the stub server');
          st.done.push(st.pending);
          st.pending = null;
          save();
        }
        const next = STEPS.find(([via]) => !st.done.includes(via));
        if (next) say(`Back on BT-A3 after the tab was taken away. Continuing from checklist step ${next[2]} (`, bold(next[1]), ').');
        const again = button('a3-restart', 'Start BT-A3 again', () => {
          drop();
          location.href = '/?case=bt-a3';
        });
        if (!next) {
          again.remove();
          drop();
          return;
        }
      }
      const start = location.href;
      const f = frame(probe('a3'));
      const m = await waitMsg(gateMsg(f, C, 'result-set'), 15000);
      if (!m) return rec('bt-a3.frame_answered', false, true), drop();
      await sleep(1500);
      if (!resuming) rec('bt-a3.frame_cannot_navigate_top', !left && location.href === start, true, m.data.results.top_nav || '');
      // With user activation (a tap in the frame): what the missing allow-top-navigation stops.
      for (const [via, label] of STEPS.slice(0, 3)) {
        if (st.done.includes(via)) continue;
        const p = say('Tap ', bold(label), ' inside the frame below.');
        const t = await waitMsg((x) => gateMsg(f, C, 'top-try')(x) && x.data.via === via, 120000);
        p.remove();
        if (!t) return rec(`bt-a3.click_${via}_tried`, false, true, 'the control was not tapped'), drop();
        st.pending = via;
        save();
        await sleep(1500);
        const err = inbox.findIndex((x) => gateMsg(f, C, 'top-try')(x) && x.data.via === `${via}-error`);
        const note = err >= 0 ? `threw ${inbox.splice(err, 1)[0].data.error}` : '';
        st.pending = null;
        st.done.push(via);
        rec(lineOf(via), !left && location.href === start, true, note);
      }
      say('Now tap ', bold('Open a popup'), ' inside the frame below.');
      const rep = await waitMsg((x) => gateMsg(f, C, 'report')(x) && x.data.key === 'a3-popup', 120000);
      if (!rep) return rec('bt-a3.popup_reported', false, true, 'no popup opened or it did not report'), drop();
      st.pending = 'popup';
      rec('bt-a3.popup_has_no_opener', rep.data.value.opener_null, true, rep.data.value.attempt || '');
      await sleep(2000);
      st.pending = null;
      st.done.push('popup');
      check(lineOf('popup'), !left && location.href === start, true);
      drop();
    },
  },
  'bt-a4': {
    title: 'BT-A4: six slow requests in the frame do not delay the node page (SS)',
    origin: 'ss',
    async run() {
      const f = frame(probe('a4'));
      const m = await waitMsg(gateMsg(f, C, 'ready'), 15000);
      if (!m) return check('bt-a4.frame_answered', false, true);
      const t0 = performance.now();
      await fetch(`/stub/ping?run=${run}&tag=a4-node`, { cache: 'no-store' });
      const dt = Math.round(performance.now() - t0);
      check('bt-a4.node_request_not_delayed', dt < 1000, true, `${dt} ms with 6 companion requests held for 5 s`);
      const done = await waitMsg(gateMsg(f, C, 'slow-done'), 20000);
      check('bt-a4.companion_slow_requests_answered', !!done, true);
    },
  },
  'bt-a5': {
    title: "BT-A5: the companion's frame-ancestors lets a listed shell frame it (SS); the node refuses to be framed",
    origin: 'ss',
    async run() {
      const f = frame(probe('a5'));
      const loaded = await waitMsg(gateMsg(f, C, 'loaded'), 8000);
      check('bt-a5.listed_origin_frames', !!loaded, true);
      if (!loaded) return;
      const m = await waitMsg(gateMsg(f, C, 'result-set'), 10000);
      check('bt-a5.node_refuses_to_be_framed', m ? !m.data.results.node_frameable : null, true);
      say('Next: ', link({ id: 'next' }, `${CFG.origins.xs}/?case=bt-a5-xs&run=${run}`, 'the same frame from the cross-site shell'));
    },
  },
  'bt-a5-xs': {
    title: "BT-A5: the companion's frame-ancestors refuses an unlisted shell (XS)",
    origin: 'xs',
    async run() {
      const f = frame(probe('a5'));
      const loaded = await waitMsg(gateMsg(f, C, 'loaded'), 6000);
      check('bt-a5.unlisted_origin_refused', !loaded, true, 'the frame should stay empty or show an error');
    },
  },
  'bt-a6': {
    title: 'BT-A6: the handoff, and a message with the exact targetOrigin reaches only that origin (SS)',
    origin: 'ss',
    signIn: true,
    async run(who) {
      // Part 1: S1 end to end (the embed entry, pre-session, hello, init, ticket, handoff).
      const route = `/t/handoff-landed.html?run=${run}&parent=${enc(location.origin)}`;
      const f1 = frame(`${C}/.well-known/wrendns-companion/v1/embed?route=${enc(route)}&theme=light`);
      const st = shellProtocol(f1, who);
      const s = await waitMsg(gateMsg(f1, C, 'result-set'), 20000);
      check(
        'bt-a6.handoff_mints_companion_session',
        s ? `${s.data.results.source}:${s.data.results.name}` : `none${st.failed ? ` (${st.failed})` : ''}`,
        'wrendns:alice',
      );
      // Part 2: the frame moves to another origin; a message for the companion's origin is dropped.
      const f = frame(probe('a6'));
      if (!(await waitMsg(gateMsg(f, C, 'loaded'), 10000))) return check('bt-a6.frame_answered', false, true);
      f.contentWindow.postMessage({ gate: 1, type: 'go', to: `${CFG.origins.evil}/t/a6-evil.html?run=${run}&parent=${enc(location.origin)}` }, C);
      const ev = await waitMsg(gateMsg(f, CFG.origins.evil, 'evil-loaded'), 10000);
      if (!ev) return check('bt-a6.frame_reached_other_origin', false, true, 'the test could not move the frame');
      f.contentWindow.postMessage({ wrendns: 1, type: 'handoff', doc_id: 'x', ticket: 'aaa.bbb.ccc', request_id: null }, C);
      await sleep(300);
      f.contentWindow.postMessage({ gate: 1, type: 'control' }, CFG.origins.evil);
      const r = await waitMsg(gateMsg(f, CFG.origins.evil, 'result-set'), 10000);
      const got = r ? r.data.results.received : null;
      check('bt-a6.message_for_companion_origin_not_delivered_elsewhere', got ? !got.includes('handoff') : null, true);
      check('bt-a6.control_message_to_actual_origin_delivered', got ? got.includes('control') : null, true);
    },
  },
  'bt-a6-csp': {
    title: "BT-A6 (with the planned CSP): the shell's frame-src stops the frame leaving the companion's origin",
    origin: 'ss',
    async run() {
      const f = frame(probe('a6'));
      if (!(await waitMsg(gateMsg(f, C, 'loaded'), 10000))) return check('bt-a6.frame_answered', false, true);
      f.contentWindow.postMessage({ gate: 1, type: 'go', to: `${CFG.origins.evil}/t/a6-evil.html?run=${run}&parent=${enc(location.origin)}` }, C);
      const ev = await waitMsg(gateMsg(f, CFG.origins.evil, 'evil-loaded'), 5000);
      check('bt-a6.planned_frame_src_blocks_other_origin', !ev, true);
    },
  },
  'bt-a7': {
    title: "BT-A7: the gate refuses a same-site request; a planted cookie never becomes the node's session (SS)",
    origin: 'ss',
    signIn: true,
    async run() {
      const f = frame(probe('a7'));
      const m = await waitMsg(gateMsg(f, C, 'result-set'), 15000);
      if (!m) return check('bt-a7.frame_answered', false, true);
      const after = await fetch(`/api/v1/me?run=${run}&tag=a7-after`, { cache: 'no-store' });
      const log = await nodeLog();
      const get = log.find((e) => e.tag === 'a7-get');
      const post = log.find((e) => e.tag === 'a7-post');
      const a = log.find((e) => e.tag === 'a7-after');
      check('bt-a7.same_site_fetch_sec_fetch_site', get ? get.secFetchSite : 'not received', 'same-site');
      check('bt-a7.same_site_fetch_carries_node_cookie', get ? get.hostSessionValues.includes('real') : null, true);
      // The code says which check refused: only `cross_site_refused` is the Fetch Metadata gate
      // (the POST would also get 403 from the Origin or CSRF checks).
      check('bt-a7.gate_refuses_same_site_get', get ? `${get.status} ${get.code}` : null, '403 cross_site_refused');
      check('bt-a7.gate_refuses_same_site_post', post ? `${post.status} ${post.code}` : null, '403 cross_site_refused');
      check('bt-a7.browser_refuses_host_prefixed_cookie_with_domain', a ? a.hostSessionValues.every((v) => v === 'real') : null, true, a ? `__Host- values at the node: ${JSON.stringify(a.hostSessionValues)}` : '');
      check('bt-a7.planted_wrendns_session_reaches_node', a ? a.sessionCookieNames.includes('wrendns_session') : null, true);
      check('bt-a7.node_answer_with_planted_cookie', after.status, 400, 'section 7.14.6: the duplicate-cookie rule refuses and clears; the planted cookie is never a session');
      check('bt-a7.planted_host_prefixed_visible_to_companion_script', m.data.results.js_host_prefixed_visible, false);
      say('Next, signed out (the 400 above signed you out): ', link({ id: 'next' }, `/?case=bt-a7-alone&run=${run}`, 'the planted cookie alone'));
    },
  },
  'bt-a7-alone': {
    title: "BT-A7, signed out: a planted wrendns_session alone is not a session on HTTPS (SS)",
    origin: 'ss',
    async run(who) {
      // The other reading of "ignored": no real session cookie, only the planted old name.
      check('bt-a7-alone.started_signed_out', !who, true, who ? 'sign out first: run BT-A7 or clear the site data' : '');
      if (who) return;
      const f = frame(probe('a7-alone'));
      if (!(await waitMsg(gateMsg(f, C, 'planted'), 15000))) return check('bt-a7-alone.frame_answered', false, true);
      const r = await fetch(`/api/v1/me?run=${run}&tag=a7-alone`, { cache: 'no-store' });
      const e = (await nodeLog()).find((x) => x.tag === 'a7-alone');
      check('bt-a7-alone.planted_wrendns_session_reaches_node', e ? e.sessionCookieNames.includes('wrendns_session') : null, true, e ? JSON.stringify(e.sessionCookieNames) : '');
      check('bt-a7-alone.node_answer', `${r.status} ${e ? e.code : ''}`, '401 unauthenticated');
      check('bt-a7-alone.not_signed_in_after', (await me()) === null, true);
    },
  },
  'bt-a8': {
    title: "BT-A8: a cookie flood from the companion gives the node's 431 page (SS)",
    origin: 'ss',
    async run() {
      const f = frame(probe('a8'));
      const m = await waitMsg(gateMsg(f, C, 'flooded'), 15000);
      if (!m) return check('bt-a8.frame_answered', false, true);
      const r = await fetch(`/stub/ping?run=${run}&tag=a8-flooded`, { cache: 'no-store' });
      const text = await r.text();
      check('bt-a8.node_answers_431', r.status, 431, `${m.data.bytes} bytes of cookies planted`);
      check('bt-a8.page_says_how_to_clear', /Too many cookies/.test(text) && /remove it/.test(text), true);
      say('Optional, by hand: open ', link({ target: '_blank', rel: 'noopener' }, '/?case=none', 'the node in a new tab'), ' now to see the page.');
      f.contentWindow.postMessage({ gate: 1, type: 'unflood' }, C);
      await waitMsg(gateMsg(f, C, 'unflooded'), 10000);
      const r2 = await fetch(`/stub/ping?run=${run}&tag=a8-cleared`, { cache: 'no-store' });
      check('bt-a8.clearing_restores_node', r2.status, 200);
    },
  },
  'bt-a9': {
    title: 'BT-A9 and BT-A10: the new tab, its form POST to the callback, and the pre-session cookie (XS)',
    origin: 'xs',
    signIn: true,
    async run() {
      const launch = (stub) =>
        `${C}/.well-known/wrendns-companion/v1/launch?return=${enc(location.origin)}&route=${enc(`/t/a9-landed.html?run=${run}`)}${stub ? '&stub=nometa' : ''}`;
      say('Tap ', bold('Open CMDB in a new tab'), '. In the new tab tap ', bold('Open CMDB'), '; the results show there.');
      button('open-tab', 'Open CMDB in a new tab', () => window.open(launch(false), '_blank', 'noopener,noreferrer'));
      say('Then the control without the referrer meta (BT-A10): tap ', bold('Control: no meta'), '.');
      button('open-tab-control', 'Control: no meta', () => window.open(launch(true), '_blank', 'noopener,noreferrer'));
    },
  },
  'bt-a11': {
    title: 'BT-A11: Sec-Fetch-Dest on the frame load, and postMessage with a wrong targetOrigin (SS)',
    origin: 'ss',
    async run() {
      const f = frame(probe('a11'));
      const m = await waitMsg(gateMsg(f, C, 'result-set'), 15000);
      if (!m) return check('bt-a11.frame_answered', false, true);
      await sleep(1500);
      const right = await waitMsg(gateMsg(f, C, 'right'), 10);
      const wrong = await waitMsg(gateMsg(f, C, 'wrong'), 10);
      check('bt-a11.frame_load_sec_fetch_dest', m.data.results.sec_fetch_dest, 'iframe');
      check('bt-a11.mismatched_target_origin_not_delivered', !wrong, true);
      check('bt-a11.matching_target_origin_delivered', !!right, true);
    },
  },
  'bt-a12': {
    title: 'BT-A12: the duplicate-cookie answer clears cookies a sibling planted for the home domain (SS)',
    origin: 'ss',
    signIn: true,
    async run() {
      const f = frame(probe('a12'));
      const m = await waitMsg(gateMsg(f, C, 'planted'), 15000);
      if (!m) return check('bt-a12.frame_answered', false, true);
      const first = await fetch(`/api/v1/me?run=${run}&tag=a12-first`, { cache: 'no-store' });
      await fetch(`/api/v1/me?run=${run}&tag=a12-next`, { cache: 'no-store' });
      const log = await nodeLog();
      const a = log.find((e) => e.tag === 'a12-first');
      const b = log.find((e) => e.tag === 'a12-next');
      check('bt-a12.planted_cookies_at_node', a ? a.sessionCookieNames : null);
      check('bt-a12.duplicate_refused', first.status, 400);
      check('bt-a12.next_request_carries_no_session_cookie', b ? b.sessionCookieNames.length === 0 : null, true, b ? JSON.stringify(b.sessionCookieNames) : '');
      say('You are now signed out of the stub node (expected).');
    },
  },
  'bt-a13': {
    title: 'BT-A13: tabs opened from the frame keep the sandbox; a tab the shell opens does not (SS)',
    origin: 'ss',
    async run() {
      const f = frame(probe('a13'));
      shellProtocol(f, null);
      if (!(await waitMsg(gateMsg(f, C, 'loaded'), 10000))) return check('bt-a13.frame_answered', false, true);
      say('Tap the three buttons in the frame one at a time. In each new tab, press OK if a dialog appears, then come back here.');
      const got = {};
      const until = Date.now() + 180000;
      while (Object.keys(got).length < 3 && Date.now() < until) {
        const r = await waitMsg((x) => gateMsg(f, C, 'report')(x) && /^a13-/.test(x.data.key), until - Date.now());
        if (r) got[r.data.key] = r.data.value;
      }
      const v = (k) => (got[k] ? got[k].confirm_returned !== true : 'no tab reported');
      check('bt-a13.window_open_tab_keeps_sandbox', v('a13-open'), true);
      check('bt-a13.link_tab_keeps_sandbox', v('a13-link'), true);
      check('bt-a13.shell_open_tab_not_sandboxed', got['a13-shell'] ? got['a13-shell'].confirm_returned === true : 'no tab reported', true);
    },
  },
  bt29: {
    title: 'BT29: alert, confirm, prompt and print do nothing in the frame; dialog.showModal() works (SS)',
    origin: 'ss',
    async run() {
      say('If a browser dialog appears, press OK (that is a difference to record).');
      const f = frame(probe('bt29'));
      const m = await waitMsg(gateMsg(f, C, 'result-set'), 30000);
      if (!m) return check('bt29.frame_answered', false, true);
      const r = m.data.results;
      check('bt29.confirm_suppressed', r.confirm_returned !== true, true, `returned ${JSON.stringify(r.confirm_returned)}`);
      check('bt29.prompt_suppressed', r.prompt_returned === null, true, `returned ${JSON.stringify(r.prompt_returned)}`);
      check('bt29.print_suppressed', !r.beforeprint, true, r.print_error || '');
      check('bt29.dialog_show_modal_works', r.showmodal_open, true);
    },
  },
  'm-rows': {
    title: 'BT26, M1 to M10: the stage 2 opaque frame under the node origin',
    origin: 'ss',
    signIn: true,
    async run() {
      await mRows();
    },
  },
};

function a1Prepare() {
  const back = `${location.origin}/?case=${caseName}&run=${run}&prepared=1`;
  say('Step 1: ', link({ id: 'prepare' }, `${C}/t/a1-set.html?run=${run}&back=${enc(back)}`, 'open CMDB directly'), ' (it sets its cookie and storage, then links back here).');
  finish('waiting for step 1');
  return 'waiting';
}

// ---- the new-tab launch view (section 7.14.11, steps 3 and 4) ------------------------------
async function launchView(who) {
  const h = location.hash;
  const q = new URLSearchParams(h.slice(h.indexOf('?') + 1));
  const nonce = q.get('nonce');
  const nometa = q.get('stub') === 'nometa';
  history.replaceState(null, '', location.pathname + location.search);
  $('#title').textContent = 'Open a companion';
  if (!who) {
    say('Sign in to the stub node first, then start again from the test page.');
    signInForm();
    return finish('signed out');
  }
  if (!nonce || !/^[A-Za-z0-9_-]{22}$/.test(nonce)) return finish('no nonce');
  say(`Open CMDB (${C}) as ${who.name}${nometa ? ' (control: without the referrer meta)' : ''}`);
  button('launch-open', 'Open CMDB', async () => {
    const r = await fetch('/api/v1/companions/cmdb/ticket', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': who.csrf },
      body: JSON.stringify({ nonce, purpose: 'signin' }),
    });
    const a = await r.json();
    if (!r.ok) return finish(`ticket refused: ${a.code}`);
    if (!nometa) {
      const meta = document.createElement('meta');
      meta.name = 'referrer';
      meta.content = 'strict-origin';
      document.head.append(meta);
    }
    const form = document.createElement('form');
    form.method = 'POST';
    form.action = `${C}/.well-known/wrendns-companion/v1/callback`;
    for (const [k, v] of [['ticket', a.ticket], ...(nometa ? [['stub', 'nometa']] : [])]) {
      const i = document.createElement('input');
      i.type = 'hidden';
      i.name = k;
      i.value = v;
      form.append(i);
    }
    document.body.append(form);
    form.submit();
  });
  finish('ready');
}

// ---- BT26's M rows (stage 2's opaque frame; for the Safari run) ---------------------------
function opaqueFrame(url) {
  const f = document.createElement('iframe');
  f.setAttribute('sandbox', 'allow-scripts allow-forms allow-popups allow-downloads');
  f.setAttribute('referrerpolicy', 'no-referrer');
  f.src = url;
  $('#pane').append(f);
  return f;
}
const opaqueMsg = (f, type) => (m) => m.source === f.contentWindow && m.origin === 'null' && m.data && m.data.gate === 1 && m.data.type === type;

async function mRows() {
  const start = location.href;
  const f = opaqueFrame(`/c/m/probe.html?run=${run}&comp=${enc(C)}`);
  const m = await waitMsg(opaqueMsg(f, 'result-set'), 30000);
  if (!m) return check('m.frame_answered', false, true);
  const r = m.data.results;
  // M1 (history): measured: Chromium and Firefox allow a path change; WebKit refuses it.
  check('m1.push_state_path', r.m1_push_path, undefined, r.m1_push_error || '');
  check('m1.push_state_query_hash', r.m1_push_qh, true);
  // M2 (storage): measured refused in all three.
  check('m2.self_origin', r.m2_self_origin, 'null');
  check('m2.local_storage_refused', r.m2_ls_refused, true);
  check('m2.document_cookie_refused', r.m2_cookie_refused, true);
  check('m2.indexeddb_refused', r.m2_idb_refused, true);
  // M3 (the node cookie on the frame's requests): measured none in Chromium and Firefox, all in WebKit.
  const log = await nodeLog();
  const g = log.find((e) => e.tag === 'm3-fetch');
  // The node's log has no `cookies` field: it lists the session cookie names a request carried
  // (`sessionCookieNames`) and the `__Host-wrendns_session` values ("real" for one it issued).
  // The note names every m3-fetch entry of the run, so a second load of this page shows too.
  const m3All = log.filter((e) => e.tag === 'm3-fetch').map((e) => `${JSON.stringify(e.sessionCookieNames)} ${JSON.stringify(e.hostSessionValues)}`);
  check('m3.fetch_origin_header', g ? g.origin : null, 'null');
  check('m3.node_cookie_attached_to_frame_fetch', g ? g.hostSessionValues.includes('real') : null, undefined, `measured: false in Chromium and Firefox, true in WebKit 27.2. Read from the first of ${m3All.length} m3-fetch log entries (names, __Host- values): ${m3All.join('; ')}`);
  check('m3.cross_origin_read_without_cors', r.m3_readable, false);
  // M4 (connect-src 'self' in the opaque document): measured blocked only in WebKit.
  const m4f = opaqueFrame(`/c/m/m4.html?run=${run}`);
  const m4 = await waitMsg(opaqueMsg(m4f, 'result-set'), 15000);
  check('m4.connect_src_self_fetch_allowed', m4 ? m4.data.results.fetch_ok : null, undefined, 'measured: allowed in Chromium and Firefox, blocked in WebKit 27.2');
  // M5 (a redirect defeats a path-scoped script-src): measured in all three. By hand, in a tab.
  say('M5: ', link({ id: 'm5', target: '_blank', rel: 'noopener' }, `/m5.html?run=${run}`, 'open the M5 page'), '; it shows its own result.');
  // M6 (a companion document at top level): by hand, links below.
  say('M6: ', link({ id: 'm6a', target: '_blank', rel: 'noopener' }, `/c/m/top.html?run=${run}`, 'with the sandbox header'), ' and ', link({ id: 'm6b', target: '_blank', rel: 'noopener' }, `/c/m/top-nosandbox.html?run=${run}`, 'without it'), '; each shows its own result.');
  // M7 (popups): the frame's popup buttons; the escape flag is a second frame.
  const f7 = document.createElement('iframe');
  f7.setAttribute('sandbox', 'allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox');
  f7.src = `/c/m/m7.html?run=${run}&comp=${enc(C)}`;
  $('#pane').append(f7);
  say('M7: tap ', bold('Open escaped popup'), ' in the M7 frame. The popup tries to navigate this tab; with COOP on HTTPS this tab should stay.');
  // M8 (referrer): an image from the opaque frame to another origin with `unsafe-url` asked for.
  const img = log.find((e) => e.tag === 'm8-img');
  check('m8.referer_sent_to_other_origin', img ? img.referer : 'not received', undefined, 'measured: none in Chromium, the origin only in Firefox and WebKit; never the path');
  check('m8.referer_never_carries_the_path', img ? !(img.referer || '').includes('/c/m/') : null, true);
  // M9 (Fetch Metadata and __Host- on plain HTTP): by hand, on the H origin.
  say('M9: ', link({ id: 'm9', target: '_blank', rel: 'noopener' }, `${CFG.origins.plain}/m9.html?run=${run}`, 'open the plain-HTTP page'), '; it shows its own result.');
  // On loopback (no --lan, or --lan 127.0.0.1 for the tunnel run) the link above is not H, since
  // browsers treat loopback as potentially trustworthy. The same page on the shell's name over
  // plain HTTP, through the proxy, is a plain-HTTP origin that is not loopback for the browser.
  if (new URL(CFG.origins.plain).hostname === '127.0.0.1' && CFG.origins.plainName) {
    say(
      'M9 on a name (the H reading when the stubs run on loopback): ',
      link({ id: 'm9-name', target: '_blank', rel: 'noopener' }, `${CFG.origins.plainName}/m9.html?run=${run}`, `open ${CFG.origins.plainName}`),
      '; it shows its own result. The link above is loopback and does not count as H.',
    );
  }
  // M10 (connections): six slow requests held by the opaque frame, then one of the node page's.
  const f10 = opaqueFrame(`/c/m/m10.html?run=${run}`);
  const ready = await waitMsg(opaqueMsg(f10, 'ready'), 15000);
  if (ready) {
    const t0 = performance.now();
    await fetch(`/stub/ping?run=${run}&tag=m10-node`, { cache: 'no-store' });
    const dt = Math.round(performance.now() - t0);
    check('m10.node_request_ms_with_six_held', dt, undefined, 'measured: about 3 ms in Chromium and Firefox, about 19 s in WebKit 27.2');
  }
  // M7's popup reports through the companion; wait for it (the person taps the button).
  const until = Date.now() + 120000;
  let rep = null;
  while (!rep && Date.now() < until) {
    rep = (await nodeLog()).find((e) => e.tag === 'report' && e.report.key === 'm7-popup');
    if (!rep) await sleep(1000);
  }
  if (rep) {
    check('m7.escaped_popup_opener_null', rep.report.value.opener_null, undefined, rep.report.value.attempt || '');
    await sleep(2000);
  } else {
    check('m7.escaped_popup_reported', false, true);
  }
  await sleep(500);
  check('m.top_page_unchanged', location.href === start, true);
}

// ---- start ---------------------------------------------------------------------------------
async function index(who) {
  $('#title').textContent = 'Companion gate: the browser tests';
  const list = document.createElement('ol');
  for (const [name, c] of Object.entries(CASES)) {
    if (name === 'bt-a1-xs' || name === 'bt-a5-xs') continue;
    const li = document.createElement('li');
    const origin = CFG.origins[c.origin];
    li.append(link({}, `${origin}/?case=${name}`, c.title), c.signIn ? ' (sign in first)' : '');
    list.append(li);
  }
  $('#ui').append(list);
  say('Sign in on each shell origin you use: ', link({}, `${CFG.origins.ss}/`, CFG.origins.ss), ' and ', link({}, `${CFG.origins.xs}/`, CFG.origins.xs), '.');
  finish(who ? 'signed in' : 'not signed in');
}

(async () => {
  if (window.top !== window) {
    // Only reachable if the node's own frame-ancestors 'none' failed (BT-A5).
    parent.postMessage({ gate: 1, type: 'node-framed' }, '*');
    return;
  }
  CFG = await (await fetch('/stub/config', { cache: 'no-store' })).json();
  C = CFG.origins.comp;
  $('#where').textContent = location.origin;
  const who = await me();
  $('#who').textContent = who ? `signed in as ${who.name}` : 'not signed in';
  if (!who) signInForm();
  if (location.hash.startsWith('#/c-launch/')) return launchView(who);
  const c = CASES[caseName];
  if (!c) return index(who);
  $('#title').textContent = c.title;
  if (c.signIn && !who) return finish('sign in first');
  try {
    if ((await c.run(who)) === 'waiting') return;
  } catch (e) {
    check('error', String(e));
  }
  if (caseName !== 'bt-a9') finish();
  else finish('waiting for the new tab');
})();
