// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.19, BT26 M9): on the plain-HTTP origin (H), a __Host- cookie set by the
// answer, then whether it is visible and sent back, and which Sec-Fetch-* headers arrive.
(async () => {
  const add = (id, value, note) => {
    const li = document.createElement('li');
    li.className = 'check info';
    li.dataset.id = id;
    li.dataset.value = JSON.stringify(value);
    li.dataset.verdict = 'info';
    li.textContent = `${id}: ${JSON.stringify(value)}. ${note}`;
    document.getElementById('checks').append(li);
  };
  add('m9.origin', location.origin, 'must be a plain-HTTP address that is not loopback to count as H');
  await fetch('/m9/set', { cache: 'no-store' });
  const e = await (await fetch('/m9/echo', { cache: 'no-store' })).json();
  add('m9.host_cookie_stored_on_http', document.cookie.includes('__Host-m9'), 'measured: refused by Chromium and Firefox, stored by WebKit');
  add('m9.host_cookie_sent_back_on_http', e.cookies.includes('__Host-m9'), 'measured: never sent back');
  add('m9.sec_fetch_site_on_http', e.secFetchSite, 'measured: none on a plain-HTTP LAN origin');
  const st = document.getElementById('status');
  st.textContent = 'done';
  st.dataset.done = '1';
})();
