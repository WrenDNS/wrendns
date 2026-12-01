// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.19, BT26 M5): a script under /c/ that records the URL it was loaded by.
if (window.m5Runs) window.m5Runs.push(document.currentScript ? document.currentScript.src : '?');
