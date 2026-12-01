// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.19): the gate's browser tests on Chromium, Firefox and WebKit.
//
// Name resolution without the hosts file:
//  - Chromium maps every *.example.test name and pi-01.local to loopback with
//    --host-resolver-rules.
//  - Firefox and WebKit have no such switch that Playwright exposes on every platform, so they
//    use the stubs' own proxy (an HTTP CONNECT proxy that only reaches the stub ports). A proxy
//    does not change what the tests measure (cookies, Fetch Metadata, frames and messages are
//    decided by the browser on the URL's name), with one exception noted in the results: a proxy
//    can change how many connections a browser keeps per host (BT-A4).
// Trust: each browser accepts the test server certificate through Playwright's
// ignoreHTTPSErrors (the S origin of section 5 asks for the test CA in the browser's own store;
// that is done by hand on the Safari run).

import { defineConfig } from '@playwright/test';

const base = Number(process.env.GATE_PORT_BASE || 18440);
const proxy = { server: `http://127.0.0.1:${base}` };

export default defineConfig({
  testDir: 'tests',
  globalSetup: './tests/global-setup.mjs',
  workers: 1,
  fullyParallel: false,
  retries: 0,
  timeout: 180_000,
  reporter: [['list']],
  use: { ignoreHTTPSErrors: true, trace: 'off' },
  projects: [
    {
      name: 'chromium',
      use: { browserName: 'chromium', launchOptions: { args: ['--host-resolver-rules=MAP *.example.test 127.0.0.1, MAP pi-01.local 127.0.0.1'] } },
    },
    { name: 'firefox', use: { browserName: 'firefox', proxy } },
    { name: 'webkit', use: { browserName: 'webkit', proxy } },
  ],
});
