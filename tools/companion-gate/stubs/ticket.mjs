// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.19): the stub node's handoff ticket and the stub companion's checks, after
// docs/design/companion-plugins.md section 7.14.4. A throwaway: only the checks the browser tests
// need (envelope, key, signature, claims, time, jti, nonce binding); no member list or tenant.

import { generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';

const b64u = (buf) => Buffer.from(buf).toString('base64url');
const HEADER = { alg: 'EdDSA', typ: 'wrendns-companion-ticket+jwt', kid: 'stub-pi-01-1' };

export const rand22 = () => randomBytes(16).toString('base64url');

export function makeSigner({ issuer, node, companion }) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const seen = new Map(); // jti -> expiry (ms)

  function issue({ user, sid, sessionExp, nonce, purpose, amr }) {
    const iat = Math.floor(Date.now() / 1000);
    const claims = {
      iss: issuer,
      aud: `wrendns-companion:${companion}`,
      node,
      via: 'lan',
      kind: 'user',
      sub: `user:${user.id}`,
      name: user.name,
      role: user.role,
      perms: [],
      amr,
      auth_time: user.authTime,
      sid,
      session_exp: sessionExp,
      purpose,
      nonce,
      iat,
      exp: iat + 60,
      jti: rand22(),
    };
    const input = `${b64u(JSON.stringify(HEADER))}.${b64u(JSON.stringify(claims))}`;
    return { ticket: `${input}.${b64u(sign(null, Buffer.from(input), privateKey))}`, claims };
  }

  /** The companion's checks 1 to 8 of section 7.14.4, in order; `nonceOk(nonce, purpose)` is check 8. */
  function check(ticket, nonceOk) {
    if (typeof ticket !== 'string' || ticket.length > 4096) return { code: 'ticket_invalid' };
    const parts = ticket.split('.');
    if (parts.length !== 3) return { code: 'ticket_invalid' };
    let header;
    let claims;
    try {
      header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
      claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    } catch {
      return { code: 'ticket_invalid' };
    }
    if (JSON.stringify(header) !== JSON.stringify(HEADER)) return { code: 'ticket_invalid' };
    if (claims.node !== node) return { code: 'ticket_key' };
    const ok = verify(
      null,
      Buffer.from(`${parts[0]}.${parts[1]}`),
      publicKey,
      Buffer.from(parts[2], 'base64url'),
    );
    if (!ok) return { code: 'ticket_invalid' };
    if (
      claims.iss !== issuer ||
      claims.aud !== `wrendns-companion:${companion}` ||
      claims.via !== 'lan' ||
      claims.kind !== 'user' ||
      !['viewer', 'operator', 'admin'].includes(claims.role)
    ) {
      return { code: 'ticket_invalid' };
    }
    const now = Math.floor(Date.now() / 1000);
    if (claims.iat > now + 10 || claims.auth_time > claims.iat + 10) return { code: 'ticket_time' };
    if (claims.exp < now - 10 || claims.exp - claims.iat > 60 || claims.session_exp <= now) {
      return { code: 'ticket_expired' };
    }
    for (const [j, until] of seen) if (until < Date.now()) seen.delete(j);
    if (seen.has(claims.jti)) return { code: 'ticket_replayed' };
    seen.set(claims.jti, Math.max((claims.exp + 10) * 1000, Date.now() + 80_000));
    const n = nonceOk(claims.nonce, claims.purpose);
    if (n) return { code: n };
    return { claims };
  }

  return { issue, check };
}
