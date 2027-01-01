// SPDX-License-Identifier: Apache-2.0
// REQ: API-920 (ADR-1248): a small stand-in for one WrenDNS node that answers
// GET /api/v1/companions/self/node-facts as contract section 18 says, or with `path` and `offCode`
// GET /api/v1/companions/self/edge-facts of section 20 (API-921). For a companion's tests.
//
// `mode`: 'facts' (the companion has the right), 'off' (it hasn't) or 'old' (a node that doesn't
// know the call). Plain HTTP on loopback: a real node takes HTTPS only.

import { createServer } from 'node:http';

export async function createNodeStub({
  facts,
  token = 'wdt_test_token',
  mode = 'facts',
  path = '/api/v1/companions/self/node-facts',
  offCode = 'companion_node_facts_off',
}) {
  const state = { mode, facts };
  const server = createServer((req, res) => {
    const send = (status, body, headers = {}) => {
      res.writeHead(status, { 'content-type': 'application/json', ...headers });
      res.end(JSON.stringify(body));
    };
    if (state.mode === 'old' || req.method !== 'GET' || req.url !== path) {
      return send(404, { code: 'not_found' });
    }
    if (req.headers.authorization !== `Bearer ${token}`) return send(401, { code: 'token_invalid' });
    if (state.mode === 'off') return send(403, { code: offCode });
    return send(200, state.facts, { 'cache-control': 'no-store' });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    state,
    url: `http://127.0.0.1:${server.address().port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}
