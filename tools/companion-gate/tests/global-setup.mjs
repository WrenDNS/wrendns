// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.19): start the stubs once for the run and stop them after it.

import { rmSync } from 'node:fs';
import { startStubs } from '../stubs/stubs.mjs';

export default async function globalSetup() {
  const { config, close } = await startStubs({ portBase: Number(process.env.GATE_PORT_BASE || 18440), quiet: true });
  process.env.GATE_CONFIG = JSON.stringify(config);
  return async () => {
    await close();
    rmSync(config.caDir, { recursive: true, force: true });
  };
}
