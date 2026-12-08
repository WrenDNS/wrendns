// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.19, BT26 M5): /c/m/m5.js records each time it runs; this page shows whether
// the direct load was blocked and the load through a redirect from /assets/ ran.
window.m5Runs = [];
document.addEventListener('DOMContentLoaded', () => {
  const add = (id, value, note) => {
    const li = document.createElement('li');
    li.className = 'check info';
    li.dataset.id = id;
    li.dataset.value = JSON.stringify(value);
    li.dataset.verdict = 'info';
    li.textContent = `${id}: ${JSON.stringify(value)}. ${note}`;
    document.getElementById('checks').append(li);
  };
  add('m5.direct_load_of_c_blocked', !window.m5Runs.some((s) => s.includes('/c/m/m5.js')), 'measured: blocked in all three');
  add('m5.load_through_redirect_ran', window.m5Runs.some((s) => s.includes('/assets/')), 'measured: ran in all three (a redirect relaxes the path)');
  const st = document.getElementById('status');
  st.textContent = 'done';
  st.dataset.done = '1';
});
