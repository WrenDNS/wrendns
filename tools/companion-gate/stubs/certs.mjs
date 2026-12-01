// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.19, the gate): test certificates made at run time with Node's standard
// library only. A throwaway CA (P-256, name-constrained to the test domain and the given
// addresses) signs one server certificate for the stub names. The CA's private key lives only in
// memory: when the stubs stop, nobody holds it, so a CA a person trusted by hand for a Safari run
// can sign nothing more. Only the public certificates are written, to a temp directory.

import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { isIP } from 'node:net';

// --- a small DER writer -------------------------------------------------------------------

function len(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const tlv = (tag, content) => Buffer.concat([Buffer.from([tag]), len(content.length), content]);
const seq = (...items) => tlv(0x30, Buffer.concat(items));
const set = (...items) => tlv(0x31, Buffer.concat(items));
const explicit = (n, content) => tlv(0xa0 + n, content);
const octet = (buf) => tlv(0x04, buf);
const bool = (v) => tlv(0x01, Buffer.from([v ? 0xff : 0x00]));
const utf8 = (s) => tlv(0x0c, Buffer.from(s, 'utf8'));
const ia5ctx = (n, s) => tlv(0x80 + n, Buffer.from(s, 'ascii'));

function int(buf) {
  let b = Buffer.from(buf);
  while (b.length > 1 && b[0] === 0 && (b[1] & 0x80) === 0) b = b.subarray(1);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return tlv(0x02, b);
}

function oid(dotted) {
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

// A BIT STRING whose unused-bit count is the number of trailing zero bits of the last byte (DER).
function bits(byte) {
  let unused = 0;
  while (unused < 7 && ((byte >> unused) & 1) === 0) unused++;
  return tlv(0x03, Buffer.from([unused, byte]));
}

function time(d) {
  // UTCTime YYMMDDHHMMSSZ (valid until 2049).
  const p = (n) => String(n).padStart(2, '0');
  const s =
    p(d.getUTCFullYear() % 100) + p(d.getUTCMonth() + 1) + p(d.getUTCDate()) +
    p(d.getUTCHours()) + p(d.getUTCMinutes()) + p(d.getUTCSeconds()) + 'Z';
  return tlv(0x17, Buffer.from(s, 'ascii'));
}

function ipBytes(ip) {
  if (isIP(ip) === 4) return Buffer.from(ip.split('.').map(Number));
  throw new Error(`only IPv4 addresses are supported in the test certificate: ${ip}`);
}

const name = (cn) => seq(set(seq(oid('2.5.4.3'), utf8(cn))));
const ext = (id, critical, value) =>
  critical ? seq(oid(id), bool(true), octet(value)) : seq(oid(id), octet(value));
const ECDSA_SHA256 = seq(oid('1.2.840.10045.4.3.2'));

function keyId(spkiDer) {
  // RFC 5280 4.2.1.2 method 1 needs the BIT STRING's bytes; a hash of the whole SPKI is also an
  // accepted unique value, and is all a key identifier has to be.
  return createHash('sha1').update(spkiDer).digest();
}

function certificate({ subject, issuer, spki, issuerSpki, issuerKey, days, extensions }) {
  const now = Date.now();
  const tbs = seq(
    explicit(0, int(Buffer.from([2]))),
    int(Buffer.concat([Buffer.from([0x01]), randomBytes(15)])),
    ECDSA_SHA256,
    name(issuer),
    seq(time(new Date(now - 3600_000)), time(new Date(now + days * 86400_000))),
    name(subject),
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

const pem = (label, der) =>
  `-----BEGIN ${label}-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;

/**
 * Make a CA and one server certificate.
 * @param {{domains: string[], names: string[], ips: string[]}} o
 *   `domains` are the DNS subtrees the CA may sign for (name constraint); `names` and `ips` go
 *   into the server certificate's subjectAltName, and each IP is a /32 the CA may sign for.
 */
export function makeCerts({ domains, names, ips }) {
  const ca = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const leaf = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const caSpki = ca.publicKey.export({ type: 'spki', format: 'der' });
  const leafSpki = leaf.publicKey.export({ type: 'spki', format: 'der' });

  const permitted = [
    ...domains.map((d) => seq(ia5ctx(2, d))),
    ...ips.map((ip) => seq(tlv(0x87, Buffer.concat([ipBytes(ip), Buffer.from([255, 255, 255, 255])])))),
  ];
  const stamp = new Date().toISOString().slice(0, 16).replace(/[-:T]/g, '');
  const caName = `WrenDNS companion gate test CA ${stamp} (remove after the test)`;

  const caDer = certificate({
    subject: caName,
    issuer: caName,
    spki: caSpki,
    issuerSpki: caSpki,
    issuerKey: ca.privateKey,
    days: 7,
    extensions: [
      ext('2.5.29.19', true, seq(bool(true), int(Buffer.from([0])))),
      ext('2.5.29.15', true, bits(0x86)),
      ext('2.5.29.30', true, seq(explicit(0, Buffer.concat(permitted)))),
    ],
  });
  const leafDer = certificate({
    subject: names[0],
    issuer: caName,
    spki: leafSpki,
    issuerSpki: caSpki,
    issuerKey: ca.privateKey,
    days: 6,
    extensions: [
      ext('2.5.29.19', true, seq()),
      ext('2.5.29.15', true, bits(0x80)),
      ext('2.5.29.37', false, seq(oid('1.3.6.1.5.5.7.3.1'))),
      ext(
        '2.5.29.17',
        false,
        seq(...names.map((n) => ia5ctx(2, n)), ...ips.map((ip) => tlv(0x87, ipBytes(ip)))),
      ),
    ],
  });

  const dir = mkdtempSync(join(tmpdir(), 'wrendns-companion-gate-'));
  writeFileSync(join(dir, 'ca.cer'), caDer);
  writeFileSync(join(dir, 'ca.pem'), pem('CERTIFICATE', caDer));
  writeFileSync(join(dir, 'server.pem'), pem('CERTIFICATE', leafDer));
  return {
    dir,
    caDer,
    caPem: pem('CERTIFICATE', caDer),
    certPem: pem('CERTIFICATE', leafDer),
    keyPem: leaf.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    caSha256: createHash('sha256').update(caDer).digest('hex').toUpperCase().match(/../g).join(':'),
  };
}
