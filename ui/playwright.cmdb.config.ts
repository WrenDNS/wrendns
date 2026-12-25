// SPDX-License-Identifier: AGPL-3.0-or-later
import { defineConfig, devices } from '@playwright/test';

// REQ: DSC-918 (T31.11c) - the CMDB companion's pages against the real companion binary
// (tests/e2e/15-cmdb-companion-ui.spec.ts starts it itself; no node is needed). Build first:
// `npm run build:cmdb` and `cargo build -p wrendns-cmdb --features dev-signin` (or set
// WRENDNS_CMDB_BIN). Run: `npm run test:e2e:cmdb`.
export default defineConfig({
  testDir: 'tests/e2e',
  testMatch: ['15-cmdb-companion-ui.spec.ts', 'cmdb-conflicts.spec.ts', 'cmdb-ci-attributes.spec.ts', 'cmdb-macd.spec.ts', 'cmdb-api-mcp-policy.spec.ts'],
  fullyParallel: false,
  workers: 1,
  retries: 0,
  expect: { timeout: process.env.CI ? 15_000 : 5_000 },
  reporter: process.env.CI ? [['list'], ['github'], ['html', { open: 'never' }]] : 'list',
  use: { trace: 'retain-on-failure' },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
});
