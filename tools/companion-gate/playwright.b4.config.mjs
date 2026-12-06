// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.26, ADR-1121 point 18) — Playwright configuration for the Stage 2 (B4)
// browser tests across Chromium, Firefox, and WebKit.

import { defineConfig } from '@playwright/test';

const base = Number(process.env.B4_PORT_BASE || 19440);
const proxy = { server: `http://127.0.0.1:${base}` };

export default defineConfig({
  testDir: 'tests',
  testMatch: 'b4-stage2.spec.mjs',
  globalSetup: './tests/b4-global-setup.mjs',
  workers: 1,
  fullyParallel: false,
  retries: 0,
  timeout: 180_000,
  reporter: [['list']],
  use: { ignoreHTTPSErrors: true, trace: 'off' },
  projects: [
    {
      name: 'chromium',
      use: {
        browserName: 'chromium',
        launchOptions: {
          args: [
            '--host-resolver-rules=MAP *.example.test 127.0.0.1, MAP pi-01.local 127.0.0.1',
          ],
        },
      },
    },
    { name: 'firefox', use: { browserName: 'firefox', proxy } },
    { name: 'webkit', use: { browserName: 'webkit', proxy } },
  ],
});
