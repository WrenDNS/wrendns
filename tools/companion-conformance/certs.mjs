// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.23, ADR-1121): Self-contained runtime P-256 test CA + server certificate
// generator for the companion conformance stub (Node.js standard library only).

import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { isIP } from 'node:net';

function derLen(n) {
  if (n < 0x80) return Buffer.from([n]);
  const out = [];
  while (n > 0) {
    out.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | out.length, ...out]);
}

const tlv = (tag, body) => Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
const seq = (...items) => tlv(0x30, Buffer.concat(items));
const set = (...items) => tlv(0x31, Buffer.concat(items));
const explicit = (n, body) => tlv(0xa0 + n, body);
const octet = (buf) => tlv(0x04, buf);
const bool = (v) => tlv(0x01, Buffer.from([v ? 0xff : 0x00]));
const utf8 = (s) => tlv(0x0c, Buffer.from(s, 'utf8'));
const ia5ctx = (n, s) => tlv(0x80 + n, Buffer.from(s, 'ascii'));

function derInt(buf) {
  let b = Buffer.from(buf);
  while (b.length > 1 && b[0] === 0 && (b[1] & 0x80) === 0) b = b.subarray(1);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return tlv(0x02, b);
}

function derOid(dotted) {
  const parts = dotted.split('.').map(Number);
  const out = [40 * parts[0] + parts[1]];
  for (const p of parts.slice(2)) {
    const stack = [p & 0x7f];
    let v = p >> 7;
    while (v > 0) {
      stack.unshift(0x80 | (v & 0x7f));
      v >>= 7;
    }
    out.push(...stack);
  }
  return tlv(0x06, Buffer.from(out));
}

function derBits(byte) {
  let unused = 0;
  while (unused < 7 && ((byte >> unused) & 1) === 0) unused++;
  return tlv(0x03, Buffer.from([unused, byte]));
}

function utcTime(d) {
  const p = (n) => String(n).padStart(2, '0');
  const s =
    p(d.getUTCFullYear() % 100) +
    p(d.getUTCMonth() + 1) +
    p(d.getUTCDate()) +
    p(d.getUTCHours()) +
    p(d.getUTCMinutes()) +
    p(d.getUTCSeconds()) +
    'Z';
  return tlv(0x17, Buffer.from(s, 'ascii'));
}

function ipv4Bytes(ip) {
  if (isIP(ip) === 4) return Buffer.from(ip.split('.').map(Number));
  throw new Error(`Unsupported IPv4 address for test cert: ${ip}`);
}

const cn = (s) => seq(set(seq(derOid('2.5.4.3'), utf8(s))));
const ext = (id, critical, val) => (critical ? seq(derOid(id), bool(true), octet(val)) : seq(derOid(id), octet(val)));
const ECDSA_SHA256 = seq(derOid('1.2.840.10045.4.3.2'));
const keyId = (spki) => createHash('sha1').update(spki).digest();
const toPem = (label, der) =>
  `-----BEGIN ${label}-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;

function buildCert({ subject, issuer, spki, issuerSpki, issuerKey, days, extensions }) {
  const now = Date.now();
  const tbs = seq(
    explicit(0, derInt(Buffer.from([2]))),
    derInt(Buffer.concat([Buffer.from([0x01]), randomBytes(15)])),
    ECDSA_SHA256,
    cn(issuer),
    seq(utcTime(new Date(now - 3600_000)), utcTime(new Date(now + days * 86400_000))),
    cn(subject),
    spki,
    explicit(
      3,
      seq(
        ext('2.5.29.14', false, octet(keyId(spki))),
        ext('2.5.29.35', false, seq(tlv(0x80, keyId(issuerSpki)))),
        ...extensions,
      ),
    ),
  );
  const sig = sign('sha256', tbs, issuerKey);
  return seq(tbs, ECDSA_SHA256, tlv(0x03, Buffer.concat([Buffer.from([0]), sig])));
}

export function makeTestCerts({ names = ['xdr.home.example.net', 'localhost'], ips = ['127.0.0.1'] } = {}) {
  const ca = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const leaf = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const caSpki = ca.publicKey.export({ type: 'spki', format: 'der' });
  const leafSpki = leaf.publicKey.export({ type: 'spki', format: 'der' });
  const caSubject = 'WrenDNS Conformance Stub CA';

  const caDer = buildCert({
    subject: caSubject,
    issuer: caSubject,
    spki: caSpki,
    issuerSpki: caSpki,
    issuerKey: ca.privateKey,
    days: 7,
    extensions: [
      ext('2.5.29.19', true, seq(bool(true), derInt(Buffer.from([0])))),
      ext('2.5.29.15', true, derBits(0x86)),
    ],
  });

  const leafDer = buildCert({
    subject: names[0],
    issuer: caSubject,
    spki: leafSpki,
    issuerSpki: caSpki,
    issuerKey: ca.privateKey,
    days: 6,
    extensions: [
      ext('2.5.29.19', true, seq()),
      ext('2.5.29.15', true, derBits(0x80)),
      ext('2.5.29.37', false, seq(derOid('1.3.6.1.5.5.7.3.1'))),
      ext(
        '2.5.29.17',
        false,
        seq(...names.map((n) => ia5ctx(2, n)), ...ips.map((ip) => tlv(0x87, ipv4Bytes(ip)))),
      ),
    ],
  });

  return {
    caPem: toPem('CERTIFICATE', caDer),
    certPem: toPem('CERTIFICATE', leafDer),
    keyPem: leaf.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    spkiSha256: createHash('sha256').update(leafSpki).digest('base64url'),
  };
}
