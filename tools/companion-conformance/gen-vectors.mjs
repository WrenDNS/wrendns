// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.23, ADR-1121): deterministic generator for Contract v1 ticket test vectors
// (docs/companions/vectors/ticket-vectors.json) and Stage 2 assertion test vectors
// (docs/companions/vectors/assertion-vectors.json). Uses only Node.js standard library crypto.

import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const OUT_DIR = join(ROOT, 'docs', 'companions', 'vectors');

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const b64u = (v) => Buffer.from(v).toString('base64url');
const det22 = (label) => createHash('sha256').update(`wrendns-vector-id:${label}`).digest().subarray(0, 16).toString('base64url');

function detKey(label, node, status = 'current') {
  const seed = createHash('sha256').update(`wrendns-vector-key:${label}`).digest();
  const privateKey = createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
  const publicKey = createPublicKey(privateKey);
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const rawPub = spki.subarray(spki.length - 32);
  const kid = createHash('sha256').update(rawPub).digest().subarray(0, 16).toString('base64url');
  const jwk = {
    kty: 'OKP',
    crv: 'Ed25519',
    x: rawPub.toString('base64url'),
    kid,
    alg: 'EdDSA',
    use: 'sig',
    node,
    status,
  };
  return { privateKey, publicKey, kid, jwk };
}

function signJws(header, payload, privateKey) {
  const input = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(payload))}`;
  const sig = sign(null, Buffer.from(input, 'utf8'), privateKey);
  return `${input}.${sig.toString('base64url')}`;
}

const NOW = 1795860000; // 2026-11-29T10:00:00Z
const ISSUER = 'wrendns:reg:3q2o7Yy4c2Zq0m9T1mB1Vw';
const COMPANION = 'xdr';
const AUD = `wrendns-companion:${COMPANION}`;

const keyPi01 = detKey('pi-01-current', 'pi-01', 'current');
const keyPi02 = detKey('pi-02-current', 'pi-02', 'current');
const keyNodeA = detKey('node-a-removed', 'node-a', 'current');
const keyUnknown = detKey('unknown-key', 'pi-01', 'current');

const MEMBERS = [
  { node: 'pi-01', api: ['https://pi-01.home.example.net:8443'], tls_pins: ['webpki'] },
  { node: 'pi-02', api: ['https://pi-02.home.example.net:8443'], tls_pins: ['webpki'] },
];

const JWKS = {
  keys: [keyPi01.jwk, keyPi02.jwk, keyNodeA.jwk],
};

const BINDING_A = createHash('sha256').update('wrendns-vector-binding:browser-a').digest().toString('base64url');
const BINDING_B = createHash('sha256').update('wrendns-vector-binding:browser-b').digest().toString('base64url');
const SID_ALICE = det22('sid-alice-1');
const SID_BOB = det22('sid-bob-1');

function baseTicketClaims(id, overrides = {}) {
  return {
    iss: ISSUER,
    aud: AUD,
    node: 'pi-01',
    via: 'lan',
    kind: 'user',
    sub: 'user:usr_01',
    name: 'alice',
    role: 'admin',
    perms: [],
    amr: ['pwd', 'otp'],
    auth_time: NOW - 120,
    sid: SID_ALICE,
    session_exp: NOW + 3600,
    purpose: 'signin',
    nonce: det22(`nonce-${id}`),
    iat: NOW,
    exp: NOW + 60,
    jti: det22(`jti-${id}`),
    ...overrides,
  };
}

function ticketHeader(kid, overrides = {}) {
  return {
    alg: 'EdDSA',
    typ: 'wrendns-companion-ticket+jwt',
    kid,
    ...overrides,
  };
}

function makeTicketVector({
  id,
  description,
  check,
  expect,
  key = keyPi01,
  headerOverrides = {},
  claimOverrides = {},
  deleteClaims = [],
  state = {},
  transformJws = null,
}) {
  const claims = baseTicketClaims(id, claimOverrides);
  for (const k of deleteClaims) delete claims[k];
  const header = ticketHeader(key.kid, headerOverrides);
  let ticket = signJws(header, claims, key.privateKey);
  if (transformJws) ticket = transformJws(ticket, header, claims);

  // Default state supplies a matching live pre-session unless overridden.
  const defaultState = {
    binding: BINDING_A,
    pre_sessions: [
      {
        nonce: claims.nonce || det22(`nonce-${id}`),
        binding: BINDING_A,
        purpose: claims.purpose === 'step_up' ? 'step_up' : 'signin',
        mode: 'frame',
        expires_at: NOW + 120,
        ...(claims.purpose === 'step_up'
          ? { action: 'isolate_host', reason: 'Isolate host 192.0.2.50', require_second_factor: true }
          : {}),
      },
    ],
    expired_pre_sessions: [],
    seen_jtis: [],
    recorded_tenant: null,
    current_session: null,
    ended_sessions: [],
    failing_nodes: [],
    ...state,
  };

  return { id, description, check, expect, state: defaultState, ticket };
}

const ticketVectors = [
  // ---- Valid vectors (check 0) ----
  makeTicketVector({
    id: 'valid_signin_unlinked',
    description: 'Valid signin ticket from pi-01 on an unlinked cluster (no tenant claim)',
    check: 0,
    expect: { ok: true, purpose: 'signin' },
  }),
  makeTicketVector({
    id: 'valid_signin_linked_first_link',
    description: 'Valid signin ticket from pi-02 introducing a cloud tenant for the first time (P4 records tenant)',
    check: 0,
    key: keyPi02,
    claimOverrides: { node: 'pi-02', tenant: 'ten_example_01' },
    expect: { ok: true, purpose: 'signin', recorded_tenant: 'ten_example_01' },
  }),
  makeTicketVector({
    id: 'valid_signin_linked_matching_tenant',
    description: 'Valid signin ticket with tenant matching previously recorded tenant',
    check: 0,
    claimOverrides: { tenant: 'ten_example_01', email: 'alice@example.net' },
    state: { recorded_tenant: 'ten_example_01' },
    expect: { ok: true, purpose: 'signin', recorded_tenant: 'ten_example_01' },
  }),
  makeTicketVector({
    id: 'valid_signin_clock_skew_upper_bound',
    description: 'Valid signin ticket at exact +10 s clock skew leeway (iat = now + 10, auth_time = iat + 10)',
    check: 0,
    claimOverrides: { iat: NOW + 10, auth_time: NOW + 20, exp: NOW + 70, session_exp: NOW + 1 },
    expect: { ok: true, purpose: 'signin' },
  }),
  makeTicketVector({
    id: 'valid_signin_exp_lower_bound',
    description: 'Valid signin ticket at exact -10 s expiry leeway (exp = now - 10, exp - iat = 60)',
    check: 0,
    claimOverrides: { iat: NOW - 70, auth_time: NOW - 120, exp: NOW - 10 },
    expect: { ok: true, purpose: 'signin' },
  }),
  makeTicketVector({
    id: 'valid_step_up_frame',
    description: 'Valid frame step_up ticket matching live session and pending step-up action',
    check: 0,
    claimOverrides: {
      purpose: 'step_up',
      step_up_at: NOW - 2,
      step_up_amr: ['pwd', 'otp'],
      step_up_action: 'isolate_host',
    },
    state: {
      current_session: { source: 'wrendns', iss: ISSUER, sub: 'user:usr_01', sid: SID_ALICE, node: 'pi-01' },
    },
    expect: { ok: true, purpose: 'step_up', effective_action: 'isolate_host' },
  }),
  makeTicketVector({
    id: 'valid_step_up_tab_action_from_record',
    description: 'Valid tab step_up ticket without step_up_action claim; effective action taken from pending step-up record (P2)',
    check: 0,
    claimOverrides: {
      purpose: 'step_up',
      step_up_at: NOW - 5,
      step_up_amr: ['oidc', 'mfa'],
    },
    state: {
      current_session: { source: 'wrendns', iss: ISSUER, sub: 'user:usr_01', sid: SID_ALICE, node: 'pi-01' },
      pre_sessions: [
        {
          nonce: det22('nonce-valid_step_up_tab_action_from_record'),
          binding: BINDING_A,
          purpose: 'step_up',
          mode: 'tab',
          return: 'https://192.0.2.11:8053',
          route: '/alerts/4711',
          action: 'isolate_host',
          reason: 'Isolate host 192.0.2.50',
          require_second_factor: true,
          expires_at: NOW + 600,
        },
      ],
    },
    expect: { ok: true, purpose: 'step_up', effective_action: 'isolate_host' },
  }),

  // ---- Check 1: Size, three base64url parts, exact header -> ticket_invalid (400) ----
  makeTicketVector({
    id: 'fail_check1_oversized',
    description: 'Check 1: ticket exceeds 4096 bytes',
    check: 1,
    claimOverrides: { pad: 'a'.repeat(3500) },
    expect: { ok: false, status: 400, code: 'ticket_invalid' },
  }),
  makeTicketVector({
    id: 'fail_check1_two_parts',
    description: 'Check 1: JWS does not have three dot-separated base64url parts',
    check: 1,
    transformJws: (t) => t.split('.').slice(0, 2).join('.'),
    expect: { ok: false, status: 400, code: 'ticket_invalid' },
  }),
  makeTicketVector({
    id: 'fail_check1_bad_typ',
    description: 'Check 1: header typ is not wrendns-companion-ticket+jwt',
    check: 1,
    headerOverrides: { typ: 'JWT' },
    expect: { ok: false, status: 400, code: 'ticket_invalid' },
  }),
  makeTicketVector({
    id: 'fail_check1_bad_alg',
    description: 'Check 1: header alg is not EdDSA',
    check: 1,
    headerOverrides: { alg: 'HS256' },
    expect: { ok: false, status: 400, code: 'ticket_invalid' },
  }),
  makeTicketVector({
    id: 'fail_check1_extra_header_member',
    description: 'Check 1: header contains forbidden extra member (jku)',
    check: 1,
    headerOverrides: { jku: 'https://pi-01.home.example.net/jwks.json' },
    expect: { ok: false, status: 400, code: 'ticket_invalid' },
  }),

  // ---- Check 2: kid in key set -> ticket_key (401) ----
  makeTicketVector({
    id: 'fail_check2_unknown_kid',
    description: 'Check 2: header kid is not present in companion key set',
    check: 2,
    key: keyUnknown,
    expect: { ok: false, status: 401, code: 'ticket_key' },
  }),

  // ---- Check 3: key node equals node claim and node is a member -> ticket_key (401) ----
  makeTicketVector({
    id: 'fail_check3_kid_wrong_node',
    description: 'Check 3: kid belongs to pi-01 but ticket node claim names pi-02',
    check: 3,
    key: keyPi01,
    claimOverrides: { node: 'pi-02' },
    expect: { ok: false, status: 401, code: 'ticket_key' },
  }),
  makeTicketVector({
    id: 'fail_check3_non_member_node',
    description: 'Check 3: kid belongs to node-a and node claim names node-a, but node-a is not in members',
    check: 3,
    key: keyNodeA,
    claimOverrides: { node: 'node-a' },
    expect: { ok: false, status: 401, code: 'ticket_key' },
  }),

  // ---- Check 4: Ed25519 signature verifies -> ticket_invalid (400) ----
  makeTicketVector({
    id: 'fail_check4_bad_signature',
    description: 'Check 4: Ed25519 signature bytes tampered',
    check: 4,
    transformJws: (t) => {
      const parts = t.split('.');
      const sig = Buffer.from(parts[2], 'base64url');
      sig[0] ^= 0xff;
      return `${parts[0]}.${parts[1]}.${sig.toString('base64url')}`;
    },
    expect: { ok: false, status: 400, code: 'ticket_invalid' },
  }),

  // ---- Check 5: iss, aud, via, kind, role, claim types -> ticket_invalid (400) ----
  makeTicketVector({
    id: 'fail_check5_wrong_iss',
    description: 'Check 5: iss does not match pairing bundle issuer',
    check: 5,
    claimOverrides: { iss: 'wrendns:reg:othercluster000000000000' },
    expect: { ok: false, status: 400, code: 'ticket_invalid' },
  }),
  makeTicketVector({
    id: 'fail_check5_wrong_aud',
    description: 'Check 5: aud names another companion',
    check: 5,
    claimOverrides: { aud: 'wrendns-companion:cmdb' },
    expect: { ok: false, status: 400, code: 'ticket_invalid' },
  }),
  makeTicketVector({
    id: 'fail_check5_aud_array',
    description: 'Check 5: aud is an array instead of a single string',
    check: 5,
    claimOverrides: { aud: [AUD] },
    expect: { ok: false, status: 400, code: 'ticket_invalid' },
  }),
  makeTicketVector({
    id: 'fail_check5_wrong_via',
    description: 'Check 5: via is relay instead of lan in v1 ticket',
    check: 5,
    claimOverrides: { via: 'relay' },
    expect: { ok: false, status: 400, code: 'ticket_invalid' },
  }),
  makeTicketVector({
    id: 'fail_check5_wrong_kind',
    description: 'Check 5: kind is client instead of user',
    check: 5,
    claimOverrides: { kind: 'client' },
    expect: { ok: false, status: 400, code: 'ticket_invalid' },
  }),
  makeTicketVector({
    id: 'fail_check5_wrong_role',
    description: 'Check 5: role is outside viewer|operator|admin',
    check: 5,
    claimOverrides: { role: 'superadmin' },
    expect: { ok: false, status: 400, code: 'ticket_invalid' },
  }),
  makeTicketVector({
    id: 'fail_check5_empty_amr',
    description: 'Check 5: amr array is empty',
    check: 5,
    claimOverrides: { amr: [] },
    expect: { ok: false, status: 400, code: 'ticket_invalid' },
  }),
  makeTicketVector({
    id: 'fail_check5_forbidden_cip',
    description: 'Check 5: ticket includes forbidden cip claim',
    check: 5,
    claimOverrides: { cip: '192.0.2.50' },
    expect: { ok: false, status: 400, code: 'ticket_invalid' },
  }),
  makeTicketVector({
    id: 'fail_check5_step_up_missing_claims',
    description: 'Check 5: purpose=step_up without required step_up_at and step_up_amr',
    check: 5,
    claimOverrides: { purpose: 'step_up' },
    expect: { ok: false, status: 400, code: 'ticket_invalid' },
  }),

  // ---- Check 6: Time checks (ticket_time vs ticket_expired, 401) ----
  makeTicketVector({
    id: 'fail_check6_future_iat',
    description: 'Check 6: iat is more than 10 s in the future (iat = now + 11) -> ticket_time',
    check: 6,
    claimOverrides: { iat: NOW + 11, exp: NOW + 71 },
    expect: { ok: false, status: 401, code: 'ticket_time' },
  }),
  makeTicketVector({
    id: 'fail_check6_auth_time_after_iat',
    description: 'Check 6: auth_time > iat + 10 -> ticket_time',
    check: 6,
    claimOverrides: { auth_time: NOW + 11 },
    expect: { ok: false, status: 401, code: 'ticket_time' },
  }),
  makeTicketVector({
    id: 'fail_check6_expired_exp',
    description: 'Check 6: exp < now - 10 -> ticket_expired',
    check: 6,
    claimOverrides: { iat: NOW - 71, auth_time: NOW - 120, exp: NOW - 11 },
    expect: { ok: false, status: 401, code: 'ticket_expired' },
  }),
  makeTicketVector({
    id: 'fail_check6_exp_window_over_60',
    description: 'Check 6: exp - iat > 60 (61 s lifetime) -> ticket_expired',
    check: 6,
    claimOverrides: { iat: NOW, exp: NOW + 61 },
    expect: { ok: false, status: 401, code: 'ticket_expired' },
  }),
  makeTicketVector({
    id: 'fail_check6_session_expired',
    description: 'Check 6: session_exp <= now -> ticket_expired',
    check: 6,
    claimOverrides: { session_exp: NOW },
    expect: { ok: false, status: 401, code: 'ticket_expired' },
  }),
  makeTicketVector({
    id: 'fail_check6_time_precedes_expired',
    description: 'Check 6 order: both iat > now + 10 and session_exp <= now -> ticket_time wins',
    check: 6,
    claimOverrides: { iat: NOW + 11, exp: NOW + 71, session_exp: NOW - 5 },
    expect: { ok: false, status: 401, code: 'ticket_time' },
  }),

  // ---- Check 7: jti replay (BEFORE check 8 nonce) -> ticket_replayed (401) ----
  makeTicketVector({
    id: 'fail_check7_replayed_jti',
    description: 'Check 7: jti already seen (runs before check 8 even when nonce is absent/consumed)',
    check: 7,
    state: {
      seen_jtis: [{ jti: det22('jti-fail_check7_replayed_jti'), until: NOW + 80 }],
      pre_sessions: [],
    },
    expect: { ok: false, status: 401, code: 'ticket_replayed' },
  }),

  // ---- Check 8: Pre-session nonce, binding, expiry, purpose -> ticket_nonce / presession_expired (401) ----
  makeTicketVector({
    id: 'fail_check8_unknown_nonce',
    description: 'Check 8: nonce does not match any live or remembered pre-session',
    check: 8,
    state: { pre_sessions: [] },
    expect: { ok: false, status: 401, code: 'ticket_nonce' },
  }),
  makeTicketVector({
    id: 'fail_check8_wrong_binding',
    description: 'Check 8: nonce exists for another browser binding cookie (must fail ticket_nonce without consuming it)',
    check: 8,
    state: {
      binding: BINDING_B,
      pre_sessions: [
        {
          nonce: det22('nonce-fail_check8_wrong_binding'),
          binding: BINDING_A,
          purpose: 'signin',
          mode: 'frame',
          expires_at: NOW + 120,
        },
      ],
    },
    expect: { ok: false, status: 401, code: 'ticket_nonce' },
  }),
  makeTicketVector({
    id: 'fail_check8_wrong_purpose',
    description: 'Check 8: pre-session purpose is signin while ticket purpose is step_up',
    check: 8,
    claimOverrides: {
      purpose: 'step_up',
      step_up_at: NOW - 1,
      step_up_amr: ['pwd', 'otp'],
    },
    state: {
      pre_sessions: [
        {
          nonce: det22('nonce-fail_check8_wrong_purpose'),
          binding: BINDING_A,
          purpose: 'signin',
          mode: 'frame',
          expires_at: NOW + 120,
        },
      ],
      current_session: { source: 'wrendns', iss: ISSUER, sub: 'user:usr_01', sid: SID_ALICE, node: 'pi-01' },
    },
    expect: { ok: false, status: 401, code: 'ticket_nonce' },
  }),
  makeTicketVector({
    id: 'fail_check8_presession_expired',
    description: 'Check 8: matching browser binding pre-session ended within 10-minute remembered window -> presession_expired',
    check: 8,
    state: {
      pre_sessions: [],
      expired_pre_sessions: [
        {
          nonce: det22('nonce-fail_check8_presession_expired'),
          binding: BINDING_A,
          purpose: 'signin',
          mode: 'tab',
          return: 'https://192.0.2.11:8053',
          route: '/alerts/4711',
          ended_at: NOW - 30,
          remember_until: NOW + 570,
        },
      ],
    },
    expect: { ok: false, status: 401, code: 'presession_expired' },
  }),

  // ---- Check 9: Tenant rule P4 -> ticket_tenant (403) ----
  makeTicketVector({
    id: 'fail_check9_unlinked_after_linked',
    description: 'Check 9 (P4): cluster had recorded tenant ten_example_01 but ticket has no tenant',
    check: 9,
    state: { recorded_tenant: 'ten_example_01' },
    expect: { ok: false, status: 403, code: 'ticket_tenant' },
  }),
  makeTicketVector({
    id: 'fail_check9_changed_tenant',
    description: 'Check 9 (P4): cluster had recorded tenant ten_example_01 but ticket carries ten_example_02',
    check: 9,
    claimOverrides: { tenant: 'ten_example_02' },
    state: { recorded_tenant: 'ten_example_01' },
    expect: { ok: false, status: 403, code: 'ticket_tenant' },
  }),

  // ---- Check 10: Step-up subject / session / action -> ticket_subject (403) ----
  makeTicketVector({
    id: 'fail_check10_step_up_no_session',
    description: 'Check 10: step_up ticket with no live wrendns session (step-up never mints a session)',
    check: 10,
    claimOverrides: {
      purpose: 'step_up',
      step_up_at: NOW - 1,
      step_up_amr: ['pwd', 'otp'],
      step_up_action: 'isolate_host',
    },
    state: { current_session: null },
    expect: { ok: false, status: 403, code: 'ticket_subject' },
  }),
  makeTicketVector({
    id: 'fail_check10_step_up_wrong_sid',
    description: 'Check 10: step_up ticket sid differs from browser live wrendns session sid',
    check: 10,
    claimOverrides: {
      purpose: 'step_up',
      step_up_at: NOW - 1,
      step_up_amr: ['pwd', 'otp'],
      step_up_action: 'isolate_host',
    },
    state: {
      current_session: { source: 'wrendns', iss: ISSUER, sub: 'user:usr_01', sid: SID_BOB, node: 'pi-01' },
    },
    expect: { ok: false, status: 403, code: 'ticket_subject' },
  }),
  makeTicketVector({
    id: 'fail_check10_step_up_wrong_sub',
    description: 'Check 10: step_up ticket user key (iss, sub) differs from live session',
    check: 10,
    claimOverrides: {
      purpose: 'step_up',
      step_up_at: NOW - 1,
      step_up_amr: ['pwd', 'otp'],
      step_up_action: 'isolate_host',
    },
    state: {
      current_session: { source: 'wrendns', iss: ISSUER, sub: 'user:usr_02', sid: SID_ALICE, node: 'pi-01' },
    },
    expect: { ok: false, status: 403, code: 'ticket_subject' },
  }),
  makeTicketVector({
    id: 'fail_check10_step_up_wrong_action',
    description: 'Check 10: frame step_up ticket step_up_action does not match pending step-up record action',
    check: 10,
    claimOverrides: {
      purpose: 'step_up',
      step_up_at: NOW - 1,
      step_up_amr: ['pwd', 'otp'],
      step_up_action: 'wipe_logs',
    },
    state: {
      current_session: { source: 'wrendns', iss: ISSUER, sub: 'user:usr_01', sid: SID_ALICE, node: 'pi-01' },
    },
    expect: { ok: false, status: 403, code: 'ticket_subject' },
  }),

  // ---- Check 11: Revocation (session_ended 401) and poll reach (poll_failing 503) ----
  makeTicketVector({
    id: 'fail_check11_session_ended',
    description: 'Check 11: remembered ended entry for sid with at >= ticket.iat -> session_ended',
    check: 11,
    state: {
      ended_sessions: [{ sid: SID_ALICE, node: 'pi-01', at: NOW, remember_until: NOW + 900 }],
    },
    expect: { ok: false, status: 401, code: 'session_ended' },
  }),
  makeTicketVector({
    id: 'fail_check11_poll_failing',
    description: 'Check 11: signing member pi-01 is in poll_failing state -> 503 poll_failing',
    check: 11,
    state: { failing_nodes: ['pi-01'] },
    expect: { ok: false, status: 503, code: 'poll_failing' },
  }),
  makeTicketVector({
    id: 'fail_check11_ended_precedes_poll_failing',
    description: 'Check 11 order: both session_ended and poll_failing present -> session_ended wins',
    check: 11,
    state: {
      ended_sessions: [{ sid: SID_ALICE, node: 'pi-01', at: NOW + 1, remember_until: NOW + 900 }],
      failing_nodes: ['pi-01'],
    },
    expect: { ok: false, status: 401, code: 'session_ended' },
  }),
];

// ---- Stage 2 (B4 pass-through) assertion vectors (§8.5, NOT live in version 1) ----
function assertionHeader(kid, overrides = {}) {
  return {
    alg: 'EdDSA',
    typ: 'wrendns-companion-assertion+jwt',
    kid,
    ...overrides,
  };
}

function baseAssertionClaims(id, overrides = {}) {
  return {
    iss: ISSUER,
    aud: AUD,
    node: 'pi-01',
    via: 'relay',
    kind: 'user',
    tenant: 'ten_example_01',
    sub: 'user:usr_01',
    name: 'alice',
    cip: '198.51.100.42',
    role: 'operator',
    perms: [],
    amr: ['pwd', 'otp'],
    auth_time: NOW - 300,
    sid: SID_ALICE,
    htm: 'GET',
    htu: '/api/alerts?q=a%2Fb',
    iat: NOW,
    exp: NOW + 30,
    jti: det22(`asrt-jti-${id}`),
    ...overrides,
  };
}

function makeAssertionVector({ id, description, expect, request = { method: 'GET', target: '/api/alerts?q=a%2Fb' }, key = keyPi01, headerOverrides = {}, claimOverrides = {} }) {
  const claims = baseAssertionClaims(id, claimOverrides);
  const header = assertionHeader(key.kid, headerOverrides);
  return {
    id,
    description,
    expect,
    request,
    assertion: signJws(header, claims, key.privateKey),
  };
}

const assertionVectors = [
  makeAssertionVector({
    id: 'stage2_valid_user_relay',
    description: 'STAGE 2: valid relayed browser assertion with exact raw htu',
    expect: { ok: true },
  }),
  makeAssertionVector({
    id: 'stage2_valid_api_client_lan',
    description: 'STAGE 2: valid API-client path assertion (kind=client, sub=token:..., no trailing ? on empty query)',
    request: { method: 'POST', target: '/api/incidents' },
    claimOverrides: {
      via: 'lan',
      kind: 'client',
      sub: 'token:tok_01',
      amr: ['token'],
      htm: 'POST',
      htu: '/api/incidents',
      cip: '2001:db8::10',
    },
    expect: { ok: true },
  }),
  makeAssertionVector({
    id: 'stage2_fail_wrong_typ',
    description: 'STAGE 2: ticket typ presented where assertion typ is required',
    headerOverrides: { typ: 'wrendns-companion-ticket+jwt' },
    expect: { ok: false, code: 'assertion_invalid' },
  }),
  makeAssertionVector({
    id: 'stage2_fail_wrong_htm',
    description: 'STAGE 2: htm does not match HTTP method',
    request: { method: 'DELETE', target: '/api/alerts?q=a%2Fb' },
    expect: { ok: false, code: 'assertion_invalid' },
  }),
  makeAssertionVector({
    id: 'stage2_fail_wrong_htu',
    description: 'STAGE 2: htu byte-for-byte mismatch (re-encoded %2F vs /)',
    request: { method: 'GET', target: '/api/alerts?q=a/b' },
    expect: { ok: false, code: 'assertion_invalid' },
  }),
  makeAssertionVector({
    id: 'stage2_fail_assertion_time_window',
    description: 'STAGE 2: exp - iat > 30 triggers distinct assertion_time code',
    claimOverrides: { exp: NOW + 31 },
    expect: { ok: false, code: 'assertion_time' },
  }),
  makeAssertionVector({
    id: 'stage2_fail_assertion_time_expired',
    description: 'STAGE 2: exp < now - 10 triggers assertion_time',
    claimOverrides: { iat: NOW - 41, exp: NOW - 11 },
    expect: { ok: false, code: 'assertion_time' },
  }),
  makeAssertionVector({
    id: 'stage2_fail_kid_wrong_node',
    description: 'STAGE 2: kid belongs to pi-01 while node claim names pi-02',
    claimOverrides: { node: 'pi-02' },
    expect: { ok: false, code: 'assertion_key' },
  }),
];

mkdirSync(OUT_DIR, { recursive: true });
writeFileSync(
  join(OUT_DIR, 'ticket-vectors.json'),
  `${JSON.stringify(
    {
      schema: 'wrendns.companion.ticket-vectors/1',
      contract: 1,
      now: NOW,
      now_rfc3339: new Date(NOW * 1000).toISOString(),
      issuer: ISSUER,
      companion_id: COMPANION,
      members: MEMBERS,
      jwks: JWKS,
      vectors: ticketVectors,
    },
    null,
    2,
  )}\n`,
  'utf8',
);

writeFileSync(
  join(OUT_DIR, 'assertion-vectors.json'),
  `${JSON.stringify(
    {
      schema: 'wrendns.companion.assertion-vectors/1',
      stage: 'stage-2-not-in-v1',
      contract: 1,
      now: NOW,
      now_rfc3339: new Date(NOW * 1000).toISOString(),
      issuer: ISSUER,
      companion_id: COMPANION,
      members: MEMBERS,
      jwks: JWKS,
      vectors: assertionVectors,
    },
    null,
    2,
  )}\n`,
  'utf8',
);

console.log(`Generated ${ticketVectors.length} ticket vectors and ${assertionVectors.length} Stage 2 assertion vectors.`);
