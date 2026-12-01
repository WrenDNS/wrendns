// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.19, BT-A9 and BT-A10): the stub companion's generated callback page (section
// 7.14.11, steps 5 and 6). It shows the `Origin` the callback saw on the shell's form POST, then
// posts the ticket to `handoff` from this document, which must carry the pre-session cookie.

const b = document.body.dataset;
const $ = (s) => document.querySelector(s);
function check(id, value, expected, note = '', verdictOverride) {
  const li = document.createElement('li');
  const verdict = verdictOverride || (expected === undefined ? 'info' : JSON.stringify(value) === JSON.stringify(expected) ? 'pass' : 'differs');
  li.className = `check ${verdict}`;
  li.dataset.id = id;
  li.dataset.value = JSON.stringify(value ?? null);
  li.dataset.expected = expected === undefined ? '' : JSON.stringify(expected);
  li.dataset.verdict = verdict;
  li.textContent = `${id}: ${JSON.stringify(value ?? null)}${expected === undefined ? ' (recorded)' : ` (design: ${JSON.stringify(expected)}) ${verdict.toUpperCase()}`}${note ? `. ${note}` : ''}`;
  $('#checks').append(li);
}
const finish = () => {
  $('#status').textContent = 'done';
  $('#status').dataset.done = '1';
};

(async () => {
  const seen = b.originSeen;
  const launch = (b.launchOrigins || '').split(' ');
  if (b.stub === 'nometa') {
    // The control (no referrer meta): record what the callback saw.
    check('bt-a10.callback_origin_without_meta', seen, undefined, b.code ? `the callback answered ${b.code}` : '');
    return finish();
  }
  check('bt-a10.callback_origin_is_the_shell', seen, 'a launch origin', `launch origins: ${launch.join(', ')}`, launch.includes(seen) ? 'pass' : 'differs');
  if (!b.ticket) {
    check('bt-a9.handoff_result', b.code, 'ok', 'the callback refused the POST');
    return finish();
  }
  const r = await fetch('/.well-known/wrendns-companion/v1/handoff', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ticket: b.ticket }),
  });
  const a = await r.json();
  check('bt-a9.pre_session_cookie_sent_on_same_origin_fetch', a.stub ? a.stub.pre_session_cookie_sent : null, true);
  check('bt-a9.handoff_result', r.ok ? 'ok' : a.code, 'ok');
  if (r.ok && a.route) {
    const l = document.createElement('a');
    l.id = 'continue';
    // Only the stub's own landing pages, with the query string they use.
    const ru = new URL(String(a.route), location.origin);
    const page = ['/t/a9-landed.html', '/t/handoff-landed.html'].find((p) => p === ru.pathname);
    l.href = page ? page + ru.search : '/t/a9-landed.html';
    l.textContent = 'Continue to CMDB';
    $('#next').append(l);
  }
  finish();
})();
