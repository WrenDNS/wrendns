// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.19): start the stubs by hand, for a Safari run from a Mac or a phone.
//   node stubs/start.mjs                    loopback only (this machine's browsers)
//   node stubs/start.mjs --lan 192.0.2.20   listen on every address; the cross-site shell is
//                                           https://192.0.2.20:18441 (use this machine's address)
//   node stubs/start.mjs --lan 127.0.0.1    the tunnel run (tests/safari-webdriver.mjs): loopback
//                                           only; the cross-site shell is https://127.0.0.1:18441
//                                           and the Mac reaches the four ports through `ssh -R`
//   --port-base 18440                       proxy, node, companion and plain HTTP on 18440 to 18443
// Stop with Ctrl+C. The CA's private key is never written, so it dies with this process.

import { rmSync } from 'node:fs';
import { startStubs } from './stubs.mjs';

const args = process.argv.slice(2);
const opt = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};
const lan = opt('--lan') || null;
if (lan && !/^\d{1,3}(\.\d{1,3}){3}$/.test(lan)) {
  console.error('--lan takes this machine\'s IPv4 address');
  process.exit(2);
}
const portBase = Number(opt('--port-base') || 18440);
const { config, close } = await startStubs({ portBase, lan });
if (lan && lan !== '127.0.0.1') {
  console.log(`\nOn the Mac or phone: open http://${lan}:${config.ports.proxy}/ and follow tools/companion-gate/SAFARI-CHECKLIST.md.`);
}
process.on('SIGINT', async () => {
  await close();
  rmSync(config.caDir, { recursive: true, force: true });
  process.exit(0);
});
