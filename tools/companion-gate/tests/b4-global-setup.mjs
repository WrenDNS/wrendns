// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.26) — Global setup for Stage 2 B4 browser tests: starts the stub node,
// TCP relay stub, and CONNECT proxy before Playwright launches Chromium/Firefox/WebKit.

import { startB4Bench } from '../stubs/b4-stub.mjs';

export default async function globalSetup() {
  const portBase = Number(process.env.B4_PORT_BASE || 19440);
  const bench = await startB4Bench({ portBase });
  process.env.B4_CONFIG = JSON.stringify({ origins: bench.origins, ports: bench.ports });
  return async () => {
    await bench.close();
  };
}
