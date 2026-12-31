// SPDX-License-Identifier: Apache-2.0
// REQ: API-906 (T31.23, ADR-1121): Normative Contract v1 companion state machine, 11-step
// ticket verifier (§7.14.4), key/member majority merger (§7.14.5), P1/P2/P4 session & poll
// manager (§7.14.6), and Stage 2 assertion verifier (§8.5).

import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto';
import { isIP } from 'node:net';

const ID22_RE = /^[A-Za-z0-9_-]{22}$/;
const TENANT_RE = /^[A-Za-z0-9._-]{1,64}$/;
const NODE_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const ACTION_RE = /^[\x20-\x7e]{1,64}$/;
const ROLES = new Set(['viewer', 'operator', 'admin']);
const AMR_VALUES = new Set(['pwd', 'otp', 'oidc', 'mfa']);
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export const STATUS_FOR_CODE = {
  ticket_invalid: 400,
  bad_request: 400,
  bad_return: 400,
  bad_route: 400,
  ticket_key: 401,
  ticket_time: 401,
  ticket_expired: 401,
  ticket_nonce: 401,
  presession_expired: 401,
  ticket_replayed: 401,
  session_ended: 401,
  ticket_tenant: 403,
  ticket_subject: 403,
  not_licensed: 403,
  not_registered: 403,
  no_session: 403,
  origin_refused: 403,
  local_account_only: 403,
  local_session: 409,
  nothing_pending: 409,
  session_changed: 409,
  rate_limited: 429,
  internal: 500,
  poll_failing: 503,
};

export function rand22() {
  return randomBytes(16).toString('base64url');
}

export function randBinding() {
  return randomBytes(32).toString('base64url');
}

export function jwkToPublicKey(jwk) {
  if (!jwk || jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string') {
    throw new Error('Invalid Ed25519 JWK');
  }
  const raw = Buffer.from(jwk.x, 'base64url');
  if (raw.length !== 32) throw new Error('Invalid Ed25519 public key length');
  return createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
    format: 'der',
    type: 'spki',
  });
}

export function deriveKid(jwk) {
  const raw = Buffer.from(jwk.x, 'base64url');
  return createHash('sha256').update(raw).digest().subarray(0, 16).toString('base64url');
}

export function checkRoute(raw, selfOrigin) {
  if (typeof raw !== 'string' || !raw.startsWith('/') || raw.startsWith('//') || /[\\\x00-\x1f\x7f]/.test(raw)) {
    return false;
  }
  let u;
  try {
    u = new URL(raw, selfOrigin);
  } catch {
    return false;
  }
  if (u.origin !== selfOrigin) return false;
  let decoded;
  try {
    decoded = decodeURIComponent(u.pathname).toLowerCase();
  } catch {
    return false;
  }
  if (decoded.startsWith('/.well-known/wrendns-companion/')) return false;
  if (
    Buffer.byteLength(u.pathname) > 1024 ||
    Buffer.byteLength(u.search) > 2048 ||
    Buffer.byteLength(u.hash) > 256
  ) {
    return false;
  }
  return true;
}

export function normalizeRateKey(remoteAddr) {
  const raw = String(remoteAddr || '127.0.0.1').replace(/^::ffff:/, '');
  if (isIP(raw) === 6) {
    // Canonical IPv6 /64 prefix key per §7.14.6.
    const expanded = expandIpv6(raw);
    return expanded.slice(0, 4).join(':') + '::/64';
  }
  return raw;
}

function expandIpv6(addr) {
  const [left, right] = addr.toLowerCase().split('::');
  const l = left ? left.split(':').filter(Boolean) : [];
  const r = right ? right.split(':').filter(Boolean) : [];
  const fill = Math.max(0, 8 - l.length - r.length);
  return [...l, ...Array(fill).fill('0'), ...r].map((h) => h.padStart(4, '0'));
}

function parseExactJws(token, expectedTyp, maxBytes = 4096) {
  if (typeof token !== 'string' || Buffer.byteLength(token, 'utf8') > maxBytes) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  if (!parts.every((p) => /^[A-Za-z0-9_-]+$/.test(p))) return null;
  let header;
  let claims;
  try {
    header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  if (!header || typeof header !== 'object' || Array.isArray(header)) return null;
  if (!claims || typeof claims !== 'object' || Array.isArray(claims)) return null;
  const hKeys = Object.keys(header);
  if (
    hKeys.length !== 3 ||
    header.alg !== 'EdDSA' ||
    header.typ !== expectedTyp ||
    typeof header.kid !== 'string' ||
    header.kid.length === 0
  ) {
    return null;
  }
  return { parts, header, claims };
}

/** Section 6.1: the origins that more than one member lists. */
export function sharedOrigins(members) {
  const seen = new Set();
  const shared = new Set();
  for (const m of members) {
    for (const o of new Set(m.api)) {
      if (seen.has(o)) shared.add(o);
      seen.add(o);
    }
  }
  return shared;
}

/**
 * Section 6.1: one call to `member` for `self`, `self/keys` or `self/ended-sessions`, over its origins in
 * order. An answer that names another node is not this member's, and a refusal of the token names nobody:
 * over an origin that several members list it is kept only while no later origin gives this member's answer.
 * `fetchAt(origin)` gives `{ status, json }` or throws.
 *
 * @returns {Promise<{ fromNode, status, errorCode?, json?, origin?, sharedOrigin?, named? }>} for `mergeNodeAnswers`;
 *   `status` is null when the member gave no answer.
 */
export async function callMember(member, members, fetchAt) {
  const shared = sharedOrigins(members);
  let refusal = null;
  for (const origin of member.api) {
    let answer;
    try {
      answer = await fetchAt(origin);
    } catch {
      continue;
    }
    const { status, json } = answer;
    if (status >= 200 && status < 300) {
      if (json?.node !== member.node) continue;
      return { fromNode: member.node, status, json, origin, sharedOrigin: shared.has(origin), named: true };
    }
    const errorCode = json?.code;
    const refused = status === 401 && (errorCode === 'token_invalid' || errorCode === 'companion_removed');
    if (refused && shared.has(origin)) {
      refusal ??= { fromNode: member.node, status, errorCode, origin, sharedOrigin: true };
      continue;
    }
    return { fromNode: member.node, status, errorCode, json, origin, sharedOrigin: shared.has(origin) };
  }
  return refusal ?? { fromNode: member.node, status: null };
}

function sortedMembersKey(members) {
  const norm = [...members]
    .map((m) => ({
      node: m.node,
      api: [...m.api].sort(),
      tls_pins: [...m.tls_pins].sort(),
    }))
    .sort((a, b) => a.node.localeCompare(b.node));
  return JSON.stringify(norm);
}

/**
 * Full Contract v1 companion state machine (verifier, pre-session store, P1 sessions,
 * P2 step-up records, P4 tenant tracking, ended-sessions polling, key/Self merging).
 */
export class CompanionState {
  constructor({
    companionId = 'xdr',
    label = 'XDR',
    issuer = 'wrendns:reg:3q2o7Yy4c2Zq0m9T1mB1Vw',
    origin = 'https://xdr.home.example.net',
    members = [],
    jwks = { keys: [] },
    frameOrigins = [],
    launchOrigins = [],
    shells = [],
    token = 'wdt_stub_initial_token_0000000000',
    enabled = true,
    removed = false,
    roleMap = { viewer: 'viewer', operator: 'analyst', admin: 'admin' },
    maxSessionSeconds = 12 * 3600,
    recordedTenant = null,
    nowMs = () => Date.now(),
    onRefreshKeys = null,
    onImmediatePoll = null,
    maxGlobalPreSessions = 10_000,
  } = {}) {
    this.companionId = companionId;
    this.label = label;
    this.issuer = issuer;
    this.origin = origin;
    this.token = token;
    this.enabled = enabled;
    this.removed = removed;
    this.pairingNeeded = false;
    this.roleMap = roleMap;
    this.maxSessionSeconds = Math.min(maxSessionSeconds, 12 * 3600);
    this.recordedTenant = recordedTenant;
    this.nowMs = nowMs;
    this.onRefreshKeys = onRefreshKeys;
    this.onImmediatePoll = onImmediatePoll;
    this.maxGlobalPreSessions = maxGlobalPreSessions;

    this.frameOrigins = [...frameOrigins];
    this.launchOrigins = [...launchOrigins];
    this.shells = [...shells];
    this.minRole = 'viewer';

    // Members & per-member keys (§7.14.5)
    this.members = new Map(); // node -> member obj
    for (const m of members) this.members.set(m.node, { ...m });
    this.keysByNode = new Map(); // node -> Map(kid -> { jwk, publicKey })
    for (const jwk of jwks.keys || []) {
      this._storeKeyForNode(jwk.node, jwk);
    }

    // Stores (shared across instances in production)
    this.seenJtis = new Map(); // jti -> expireSec
    this.preSessions = new Map(); // nonce -> record
    this.expiredPreSessions = new Map(); // nonce -> remembered record (10 min)
    this.preRateWindow = new Map(); // rateKey -> [timestampsMs]
    this.sessions = new Map(); // cookieValue -> session obj
    this.pendingReplacements = new Map(); // binding -> pending obj (5 min, 1 per binding)
    this.droppedPendingReasons = new Map(); // pendingId -> { status, code, route, return, expiresAt }
    this.droppedStepUpReasons = new Map(); // nonce -> { binding, status, code, route, return, expiresAt }
    this.endedSessions = new Map(); // sid -> { sid, node, at, rememberUntil }

    // Per-member poll state (§7.14.6)
    this.pollState = new Map(); // node -> { cursor, lastSuccessSec, firstActiveSec, failing }
    for (const node of this.members.keys()) {
      this.pollState.set(node, { cursor: null, lastSuccessSec: null, firstActiveSec: null, failing: false });
    }
    // Section 6.2: what each member said last of the token in use: 'accepts', 'refuses', 'removed', or
    // 'refused_by_some' (refused over an origin that several members list).
    this.tokenWords = new Map();
    // The members that refused the token themselves and have not accepted it since. Silence takes nobody out.
    // One that only drew a refusal over a shared origin is not here: that word lapses (`noteTokenRound`).
    this.tokenRefusing = new Set();
    this.missedRounds = new Map(); // node -> rounds in a row without an answer
    this.lastRoundSec = -Infinity;
    this.patienceUntilSec = 0;
    this.recheckAtSec = null; // null: the same token is never tried again
    this.lastKeyRefreshSec = -Infinity;
    this.lastRevokeRefreshSec = -Infinity;
  }

  nowSec() {
    return Math.floor(this.nowMs() / 1000);
  }

  _storeKeyForNode(node, jwk) {
    if (!this.keysByNode.has(node)) this.keysByNode.set(node, new Map());
    this.keysByNode.get(node).set(jwk.kid, { jwk: { ...jwk }, publicKey: jwkToPublicKey(jwk) });
  }

  _findKey(kid) {
    for (const map of this.keysByNode.values()) {
      if (map.has(kid)) return map.get(kid);
    }
    return null;
  }

  currentFrameAncestors() {
    if (!this.enabled || this.removed || this.frameOrigins.length === 0) return "'none'";
    return this.frameOrigins.join(' ');
  }

  health() {
    const now = this.nowSec();
    this.evaluatePollHealth(now);
    const time = new Date(this.nowMs()).toISOString();
    if (this.pairingNeeded) {
      return { status: 'degraded', reason: 'pairing_needed', version: '1.0.0-conformance', time };
    }
    for (const ps of this.pollState.values()) {
      if (ps.failing) {
        return { status: 'degraded', reason: 'poll_failing', version: '1.0.0-conformance', time };
      }
    }
    if (this.tokenRefusing.size > 0 || this.judgeToken() !== 'fine') {
      return { status: 'degraded', reason: 'token_refused', version: '1.0.0-conformance', time };
    }
    return { status: 'ok', version: '1.0.0-conformance', time };
  }

  getSessionByCookie(cookieVal) {
    if (!cookieVal) return null;
    const s = this.sessions.get(cookieVal);
    if (!s) return null;
    if (s.expiresAt <= this.nowSec()) {
      this.sessions.delete(cookieVal);
      return null;
    }
    return s;
  }

  createLocalSession({ name = 'local-admin', role = 'admin', ttlSec = 3600 } = {}) {
    const cookieVal = randomBytes(24).toString('base64url');
    const now = this.nowSec();
    const session = {
      source: 'local',
      name,
      role,
      createdAt: now,
      expiresAt: now + ttlSec,
    };
    this.sessions.set(cookieVal, session);
    return { cookieVal, session };
  }

  hasActiveRecordsForNode(node) {
    const now = this.nowSec();
    for (const s of this.sessions.values()) {
      if (s.source === 'wrendns' && s.node === node && s.expiresAt > now) return true;
    }
    for (const p of this.pendingReplacements.values()) {
      if (p.node === node && p.expiresAt > now) return true;
    }
    for (const ps of this.preSessions.values()) {
      if (ps.purpose === 'step_up' && ps.node === node && ps.expiresAt > now) return true;
    }
    return false;
  }

  _noteNodeActive(node) {
    let ps = this.pollState.get(node);
    if (!ps) {
      ps = { cursor: null, lastSuccessSec: null, firstActiveSec: null, failing: false };
      this.pollState.set(node, ps);
    }
    const wasIdle = ps.firstActiveSec === null;
    if (wasIdle) {
      ps.firstActiveSec = this.nowSec();
      this.onImmediatePoll?.(node);
    }
  }

  evaluatePollHealth(now = this.nowSec()) {
    for (const [node, ps] of this.pollState.entries()) {
      if (!this.hasActiveRecordsForNode(node)) {
        ps.firstActiveSec = null;
        continue;
      }
      if (ps.firstActiveSec === null) ps.firstActiveSec = now;
      const baseline = Math.max(ps.lastSuccessSec ?? -Infinity, ps.firstActiveSec);
      if (now - baseline >= 900) {
        this.markMemberPollFailing(node);
      }
    }
  }

  markMemberPollFailing(node) {
    let ps = this.pollState.get(node);
    if (!ps) {
      ps = { cursor: null, lastSuccessSec: null, firstActiveSec: null, failing: true };
      this.pollState.set(node, ps);
    }
    ps.failing = true;
    // End every ticket-made session from node and drop its pending records (§7.14.6).
    for (const [k, s] of this.sessions.entries()) {
      if (s.source === 'wrendns' && s.node === node) this.sessions.delete(k);
    }
    for (const [b, p] of this.pendingReplacements.entries()) {
      if (p.node === node) {
        this.pendingReplacements.delete(b);
        this.droppedPendingReasons.set(p.id, {
          binding: b,
          status: 503,
          code: 'poll_failing',
          mode: p.mode,
          route: p.route,
          return: p.return,
          expiresAt: p.expiresAt,
        });
      }
    }
    for (const [nonce, pre] of this.preSessions.entries()) {
      if (pre.purpose === 'step_up' && pre.node === node) {
        this.preSessions.delete(nonce);
        this.droppedStepUpReasons.set(nonce, {
          binding: pre.binding,
          status: 503,
          code: 'poll_failing',
          mode: pre.mode,
          route: pre.route,
          return: pre.return,
          expiresAt: pre.expiresAt,
        });
      }
    }
  }

  recordPollSuccess(node, endedAnswer) {
    const now = this.nowSec();
    let ps = this.pollState.get(node);
    if (!ps) {
      ps = { cursor: null, lastSuccessSec: now, firstActiveSec: null, failing: false };
      this.pollState.set(node, ps);
    }
    ps.lastSuccessSec = now;
    ps.failing = false;
    if (endedAnswer?.cursor) ps.cursor = endedAnswer.cursor;
    for (const entry of endedAnswer?.ended || []) {
      this.applyEndedEntry(node, entry.sid, entry.at);
    }
  }

  applyCursorExpired(node) {
    const cutoff = this.nowSec() - 24 * 3600;
    for (const [k, s] of this.sessions.entries()) {
      if (s.source === 'wrendns' && s.node === node && s.latestIat < cutoff) {
        this.sessions.delete(k);
      }
    }
    const ps = this.pollState.get(node);
    if (ps) ps.cursor = null;
  }

  applyEndedEntry(node, sid, at) {
    const now = this.nowSec();
    const existing = this.endedSessions.get(sid);
    if (!existing || at > existing.at) {
      this.endedSessions.set(sid, { sid, node, at, rememberUntil: now + 900 });
    }
    for (const [k, s] of this.sessions.entries()) {
      if (s.source === 'wrendns' && s.sid === sid && s.latestIat <= at) {
        this.sessions.delete(k);
      }
    }
    for (const [b, p] of this.pendingReplacements.entries()) {
      if (p.sid === sid && p.iat <= at) {
        this.pendingReplacements.delete(b);
        this.droppedPendingReasons.set(p.id, {
          binding: b,
          status: 401,
          code: 'session_ended',
          mode: p.mode,
          route: p.route,
          return: p.return,
          expiresAt: p.expiresAt,
        });
      }
    }
    for (const [nonce, pre] of this.preSessions.entries()) {
      if (pre.purpose === 'step_up' && pre.sid === sid) {
        this.preSessions.delete(nonce);
        this.droppedStepUpReasons.set(nonce, {
          binding: pre.binding,
          status: 401,
          code: 'session_ended',
          mode: pre.mode,
          route: pre.route,
          return: pre.return,
          expiresAt: pre.expiresAt,
        });
      }
    }
  }

  setDisabled() {
    this.enabled = false;
    this._dropAllWrendnsState();
  }

  setRemoved() {
    this.enabled = false;
    this.removed = true;
    this._dropAllWrendnsState();
  }

  _dropAllWrendnsState() {
    for (const [k, s] of this.sessions.entries()) {
      if (s.source === 'wrendns') this.sessions.delete(k);
    }
    this.pendingReplacements.clear();
    for (const [nonce, pre] of this.preSessions.entries()) {
      if (pre.purpose === 'step_up') this._rememberEndedPreSession(nonce, pre);
    }
  }

  acceptTenantChange(newTenant) {
    this.recordedTenant = newTenant ?? null;
  }

  importPairingBundle(bundle) {
    this.companionId = bundle.companion_id;
    this.label = bundle.label;
    this.issuer = bundle.issuer;
    this.token = bundle.token;
    this.origin = bundle.upstream;
    this.frameOrigins = [...bundle.frame_origins];
    this.launchOrigins = [...bundle.launch_origins];
    this.shells = [...bundle.shells];
    this.enabled = true;
    this.removed = false;
    this.pairingNeeded = false;
    this._newToken(0);
    this.recheckAtSec = null;
    this.members.clear();
    for (const m of bundle.members) this.members.set(m.node, { ...m });
    this.keysByNode.clear();
    for (const jwk of bundle.jwks.keys) this._storeKeyForNode(jwk.node, jwk);
    this.pollState.clear();
    for (const m of bundle.members) {
      this.pollState.set(m.node, { cursor: null, lastSuccessSec: null, firstActiveSec: null, failing: false });
    }
  }

  /** Section 6.2: a rotated token that the companion pulled itself. Refusals wait 10 minutes. */
  adoptPulledToken(token) {
    this.token = token;
    this.pairingNeeded = false;
    this.recheckAtSec = null;
    this._newToken(this.nowSec() + 600);
  }

  _newToken(patienceUntilSec) {
    this.tokenRefusing.clear();
    this._voidWords();
    this.patienceUntilSec = patienceUntilSec;
  }

  _voidWords() {
    this.tokenWords.clear();
    this.missedRounds.clear();
    this.lastRoundSec = -Infinity;
    this.patienceUntilSec = 0;
  }

  /**
   * Section 6.2: what one answer says of the token, or null. `sharedOrigin`: another member lists the origin
   * too; `named`: the answer names the member called. An answer that may be another member's accepts nothing.
   */
  static tokenWord({ status, errorCode, sharedOrigin = false, named = false }) {
    if (status === 401 && (errorCode === 'token_invalid' || errorCode === 'companion_removed')) {
      if (sharedOrigin) return 'refused_by_some';
      return errorCode === 'token_invalid' ? 'refuses' : 'removed';
    }
    const accepts =
      (status >= 200 && status < 300) ||
      (status === 403 && errorCode === 'companion_token_refused') ||
      (status === 401 && errorCode === 'companion_disabled');
    return accepts && (named || !sharedOrigin) ? 'accepts' : null;
  }

  /**
   * Section 6.2: one round over all members. A member's last word stands until it says something else, or
   * gives no answer in two rounds in a row. Rounds within a minute count as one.
   */
  noteTokenRound(answers) {
    const heard = new Set();
    for (const a of answers) {
      const word = CompanionState.tokenWord(a);
      if (!word) continue;
      this.tokenWords.set(a.fromNode, word);
      if (word === 'accepts') this.tokenRefusing.delete(a.fromNode);
      else if (word !== 'refused_by_some') this.tokenRefusing.add(a.fromNode);
      this.missedRounds.delete(a.fromNode);
      heard.add(a.fromNode);
    }
    if (this.nowSec() - this.lastRoundSec < 60) return;
    this.lastRoundSec = this.nowSec();
    for (const node of [...this.tokenWords.keys()]) {
      if (heard.has(node)) continue;
      const missed = (this.missedRounds.get(node) || 0) + 1;
      this.missedRounds.set(node, missed);
      if (missed >= 2) {
        this.tokenWords.delete(node);
        this.missedRounds.delete(node);
      }
    }
  }

  /** Section 6.2: when the same token may be tried again: 5 to 15 minutes from now, at random. */
  _planRecheck() {
    this.recheckAtSec = this.nowSec() + 300 + Math.floor(Math.random() * 601);
  }

  /** Section 6.2: enters `pairing_needed`; `final`: the same token is never tried again. */
  needPairing({ final = false } = {}) {
    this.pairingNeeded = true;
    if (final) this.recheckAtSec = null;
    else this._planRecheck();
  }

  recheckDue() {
    return this.pairingNeeded && this.recheckAtSec !== null && this.nowSec() >= this.recheckAtSec;
  }

  /**
   * Section 6.2: the answers of one later round with the same token, in `pairing_needed`. True: the state has
   * ended. 'pull_rotated_token': pull it once; `adoptPulledToken` ends the state, and `token_already_pulled`
   * makes it final (`needPairing({ final: true })`).
   */
  recheckToken(answers) {
    if (!this.recheckDue()) return false;
    const majority = Math.floor(this.members.size / 2) + 1;
    const words = answers.map((a) => [a, CompanionState.tokenWord(a)]);
    const accepted = words.filter(([a, w]) => w === 'accepts' && a.named).length;
    if (words.filter(([, w]) => w === 'removed').length >= majority) {
      this.recheckAtSec = null;
      return false;
    }
    const rotated = answers.filter((a) => a.status === 401 && a.errorCode === 'token_rotated' && !a.sharedOrigin);
    if (accepted < majority) {
      this._planRecheck();
      return rotated.length >= majority ? 'pull_rotated_token' : false;
    }
    this.pairingNeeded = false;
    this.recheckAtSec = null;
    this._voidWords();
    this.noteTokenRound(answers);
    return true;
  }

  /** Section 6.2: 'fine', 'refused' (health is degraded, the calls go on) or 'pairing_needed'. */
  judgeToken() {
    const count = (w) => [...this.tokenWords.values()].filter((x) => x === w).length;
    const accepts = count('accepts');
    const bySome = count('refused_by_some');
    let refuses = count('refuses') + count('removed');
    // A refusal that names nobody counts only while no member accepts the token.
    if (accepts === 0) refuses += bySome;
    if (refuses + bySome === 0) return 'fine';
    const enough = refuses > 0 && refuses >= accepts;
    return enough && this.nowSec() >= this.patienceUntilSec ? 'pairing_needed' : 'refused';
  }

  /**
   * §7.14.5 key & member merging from parallel node answers of ALL members:
   * answers: [{ fromNode, keysAnswer?, selfAnswer?, status?, errorCode?, sharedOrigin?, named? }]
   */
  mergeNodeAnswers(answers) {
    const currentCount = this.members.size;
    const majority = Math.floor(currentCount / 2) + 1;

    // 1. Check companion_removed majority among reached members (§7.14.12).
    const reached = answers.filter((a) => a.status !== undefined && a.status !== null);
    const removedVotes = reached.filter((a) => a.status === 401 && a.errorCode === 'companion_removed').length;
    if (reached.length > 0 && removedVotes > Math.floor(reached.length / 2)) {
      this.setRemoved();
      return { action: 'removed' };
    }

    // 2. Judge a refused token by all members (section 6.2).
    this.noteTokenRound(answers.map((a) => {
      const named = (a.keysAnswer || a.selfAnswer)?.node === a.fromNode || a.named;
      return { ...a, named, status: a.status ?? (a.keysAnswer || a.selfAnswer ? 200 : null) };
    }));
    if (this.judgeToken() === 'pairing_needed') {
      this.needPairing();
      return { action: 'pairing_needed' };
    }

    // 3. Check token_rotated (caller pulls rotated token once).
    const needsTokenPull = reached.some((a) => a.status === 401 && a.errorCode === 'token_rotated');

    // 4. Member list majority (§7.14.5): count only answers where answer.node === fromNode AND
    //    answer.node is in answer.members.
    const listVotes = new Map(); // canonicalKey -> { count, members }
    for (const a of answers) {
      const ka = a.keysAnswer;
      if (!ka || ka.node !== a.fromNode || !Array.isArray(ka.members)) continue;
      if (!ka.members.some((m) => m.node === ka.node)) continue;
      const key = sortedMembersKey(ka.members);
      const cur = listVotes.get(key) || { count: 0, members: ka.members };
      cur.count += 1;
      listVotes.set(key, cur);
    }
    let memberListChanged = false;
    let droppedMember = false;
    for (const { count, members } of listVotes.values()) {
      if (count >= majority) {
        const oldNodes = new Set(this.members.keys());
        const newNodes = new Set(members.map((m) => m.node));
        for (const n of oldNodes) if (!newNodes.has(n)) droppedMember = true;
        if (sortedMembersKey([...this.members.values()]) !== sortedMembersKey(members)) {
          memberListChanged = true;
          this.members.clear();
          for (const m of members) this.members.set(m.node, { ...m });
          // Remove keys & poll state of removed members immediately.
          for (const n of [...this.keysByNode.keys()]) {
            if (!this.members.has(n)) this.keysByNode.delete(n);
          }
          for (const n of [...this.tokenWords.keys()]) {
            if (!this.members.has(n)) this.tokenWords.delete(n);
          }
          for (const n of [...this.tokenRefusing]) {
            if (!this.members.has(n)) this.tokenRefusing.delete(n);
          }
          for (const n of [...this.missedRounds.keys()]) {
            if (!this.members.has(n)) this.missedRounds.delete(n);
          }
          for (const n of [...this.pollState.keys()]) {
            if (!this.members.has(n)) this.pollState.delete(n);
          }
          for (const m of members) {
            if (!this.pollState.has(m.node)) {
              this.pollState.set(m.node, { cursor: null, lastSuccessSec: null, firstActiveSec: null, failing: false });
            }
          }
        }
        break;
      }
    }

    // 5. Per-member key authority (§7.14.5): member N's keys come ONLY from N's own answer.
    for (const a of answers) {
      const ka = a.keysAnswer;
      if (!ka || ka.node !== a.fromNode || !this.members.has(a.fromNode)) continue;
      const ownKeys = (ka.keys || []).filter((k) => k.node === a.fromNode).slice(0, 3);
      if (ownKeys.length > 0) {
        this.keysByNode.set(a.fromNode, new Map());
        for (const jwk of ownKeys) this._storeKeyForNode(a.fromNode, jwk);
      }
    }

    // 6. Strict majority for each Self field (§7.14.5).
    const selfAnswers = answers.filter((a) => a.selfAnswer && this.members.has(a.fromNode)).map((a) => a.selfAnswer);
    const selfFields = ['enabled', 'frame_origins', 'launch_origins', 'shells', 'label', 'min_role'];
    for (const field of selfFields) {
      const votes = new Map();
      for (const sa of selfAnswers) {
        if (!Object.hasOwn(sa, field)) continue;
        const k = JSON.stringify(sa[field]);
        const v = votes.get(k) || { count: 0, val: sa[field] };
        v.count += 1;
        votes.set(k, v);
      }
      for (const { count, val } of votes.values()) {
        if (count >= majority) {
          if (field === 'enabled') {
            if (val === false && this.enabled) this.setDisabled();
            else this.enabled = Boolean(val);
          } else if (field === 'frame_origins') this.frameOrigins = [...val];
          else if (field === 'launch_origins') this.launchOrigins = [...val];
          else if (field === 'shells') this.shells = [...val];
          else if (field === 'label') this.label = val;
          else if (field === 'min_role') this.minRole = val;
          break;
        }
      }
    }

    return { action: needsTokenPull || droppedMember ? 'pull_rotated_token' : 'ok', memberListChanged, droppedMember };
  }

  _pruneStores() {
    const now = this.nowSec();
    for (const [j, until] of this.seenJtis.entries()) {
      if (until <= now) this.seenJtis.delete(j);
    }
    for (const [nonce, pre] of this.preSessions.entries()) {
      if (pre.expiresAt <= now) this._rememberEndedPreSession(nonce, pre);
    }
    for (const [nonce, exp] of this.expiredPreSessions.entries()) {
      if (exp.rememberUntil <= now) this.expiredPreSessions.delete(nonce);
    }
    for (const [b, p] of this.pendingReplacements.entries()) {
      if (p.expiresAt <= now) this.pendingReplacements.delete(b);
    }
    for (const [id, d] of this.droppedPendingReasons.entries()) {
      if (d.expiresAt <= now) this.droppedPendingReasons.delete(id);
    }
    for (const [n, d] of this.droppedStepUpReasons.entries()) {
      if (d.expiresAt <= now) this.droppedStepUpReasons.delete(n);
    }
    for (const [sid, e] of this.endedSessions.entries()) {
      if (e.rememberUntil <= now) this.endedSessions.delete(sid);
    }
  }

  _rememberEndedPreSession(nonce, pre) {
    this.preSessions.delete(nonce);
    this.expiredPreSessions.delete(nonce);
    this.expiredPreSessions.set(nonce, {
      nonce,
      binding: pre.binding,
      purpose: pre.purpose,
      mode: pre.mode,
      return: pre.return ?? null,
      route: pre.route ?? null,
      endedAt: this.nowSec(),
      rememberUntil: this.nowSec() + 600,
    });
    while (this.expiredPreSessions.size > 10_000) {
      const oldest = this.expiredPreSessions.keys().next().value;
      this.expiredPreSessions.delete(oldest);
    }
  }

  /**
   * POST /.well-known/wrendns-companion/v1/pre-session (§7.14.3, §7.14.6)
   */
  createPreSession({ body, bindingCookie, sessionCookie, remoteAddr }) {
    this._pruneStores();
    if (!this.enabled || this.removed) {
      return { status: 403, body: { error: 'Companion is not registered or is disabled.', code: 'not_registered' } };
    }
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return { status: 400, body: { error: 'Invalid pre-session request.', code: 'bad_request' } };
    }
    const { purpose, mode } = body;
    if (!['signin', 'step_up'].includes(purpose) || !['frame', 'tab'].includes(mode)) {
      return { status: 400, body: { error: 'Invalid purpose or mode.', code: 'bad_request' } };
    }
    if (mode !== 'tab' && (body.return !== undefined || body.route !== undefined)) {
      return { status: 400, body: { error: 'return and route are valid only for mode=tab.', code: 'bad_request' } };
    }
    if (
      purpose !== 'step_up' &&
      (body.action !== undefined || body.reason !== undefined || body.require_second_factor !== undefined)
    ) {
      return { status: 400, body: { error: 'step_up fields require purpose=step_up.', code: 'bad_request' } };
    }
    if (mode === 'tab') {
      if (typeof body.return !== 'string' || !this.launchOrigins.includes(body.return)) {
        return { status: 400, body: { error: 'Return origin is not allowed.', code: 'bad_return' } };
      }
      if (!checkRoute(body.route, this.origin)) {
        return { status: 400, body: { error: 'Invalid route.', code: 'bad_route' } };
      }
    }
    if (purpose === 'step_up') {
      if (body.action !== undefined && body.action !== null && !ACTION_RE.test(String(body.action))) {
        return { status: 400, body: { error: 'Invalid step-up action.', code: 'bad_request' } };
      }
      if (body.reason !== undefined && body.reason !== null && (typeof body.reason !== 'string' || body.reason.length > 64)) {
        return { status: 400, body: { error: 'Invalid step-up reason.', code: 'bad_request' } };
      }
    }

    // Rate limit: 60 calls / minute per client IP (IPv6 counted by /64).
    const nowMs = this.nowMs();
    const rateKey = normalizeRateKey(remoteAddr);
    const recent = (this.preRateWindow.get(rateKey) || []).filter((t) => nowMs - t < 60_000);
    if (recent.length >= 60) {
      const retryAfter = Math.max(1, Math.ceil((60_000 - (nowMs - recent[0])) / 1000));
      return {
        status: 429,
        headers: { 'Retry-After': String(retryAfter) },
        body: { error: 'Too many pre-session requests.', code: 'rate_limited' },
      };
    }
    recent.push(nowMs);
    this.preRateWindow.set(rateKey, recent);

    const session = this.getSessionByCookie(sessionCookie);
    if (purpose === 'step_up' && (!session || session.source !== 'wrendns')) {
      return { status: 403, body: { error: 'Step-up requires a live WrenDNS session.', code: 'no_session' } };
    }

    // Global store limit (10,000): refuse busiest client address rather than evicting others.
    if (this.preSessions.size >= this.maxGlobalPreSessions) {
      const counts = new Map();
      for (const p of this.preSessions.values()) counts.set(p.rateKey, (counts.get(p.rateKey) || 0) + 1);
      const maxCount = Math.max(0, ...counts.values());
      if ((counts.get(rateKey) || 0) >= maxCount) {
        return {
          status: 429,
          headers: { 'Retry-After': '10' },
          body: { error: 'Pre-session store is full.', code: 'rate_limited' },
        };
      }
    }

    const binding = bindingCookie || randBinding();
    // Enforce max 8 live pre-sessions per binding (oldest evicted into remembered ended store).
    const forBinding = [...this.preSessions.entries()]
      .filter(([, p]) => p.binding === binding)
      .sort((a, b) => a[1].createdAtMs - b[1].createdAtMs);
    while (forBinding.length >= 8) {
      const [oldNonce, oldPre] = forBinding.shift();
      this._rememberEndedPreSession(oldNonce, oldPre);
    }

    const nonce = rand22();
    const expiresIn = purpose === 'step_up' || mode === 'tab' ? 600 : 120;
    const nowSec = this.nowSec();
    const rec = {
      nonce,
      binding,
      rateKey,
      purpose,
      mode,
      return: mode === 'tab' ? body.return : null,
      route: mode === 'tab' ? body.route : null,
      action: purpose === 'step_up' ? (body.action ?? null) : null,
      reason: purpose === 'step_up' ? (body.reason ?? null) : null,
      requireSecondFactor: purpose === 'step_up' ? Boolean(body.require_second_factor) : false,
      sid: purpose === 'step_up' ? session.sid : null,
      node: purpose === 'step_up' ? session.node : null,
      createdAtMs: nowMs,
      expiresAt: nowSec + expiresIn,
    };
    this.preSessions.set(nonce, rec);
    if (purpose === 'step_up' && session?.node) this._noteNodeActive(session.node);

    return {
      status: 200,
      bindingCookie: binding,
      body: {
        nonce,
        expires_in: expiresIn,
        companion_id: this.companionId,
        label: this.label,
        session: session ? { source: session.source, name: session.name } : { source: 'none' },
      },
    };
  }

  /**
   * Normative 11-step ticket verification (§7.14.4).
   */
  async verifyTicket(ticket, { bindingCookie, currentSession }) {
    this._pruneStores();
    const now = this.nowSec();
    this.evaluatePollHealth(now);

    // Check 1: Size, 3 base64url parts, exact header -> 400 ticket_invalid
    const parsed = parseExactJws(ticket, 'wrendns-companion-ticket+jwt', 4096);
    if (!parsed) return { ok: false, status: 400, code: 'ticket_invalid' };
    const { parts, header, claims } = parsed;

    // Check 2: kid in key set (optional 1/min refresh) -> 401 ticket_key
    let keyEntry = this._findKey(header.kid);
    if (!keyEntry && this.onRefreshKeys && now - this.lastKeyRefreshSec >= 60) {
      this.lastKeyRefreshSec = now;
      await this.onRefreshKeys();
      keyEntry = this._findKey(header.kid);
    }
    if (!keyEntry) return { ok: false, status: 401, code: 'ticket_key' };

    // Check 3: key's node equals node claim AND node is on member list -> 401 ticket_key
    if (
      typeof claims.node !== 'string' ||
      keyEntry.jwk.node !== claims.node ||
      !this.members.has(claims.node)
    ) {
      return { ok: false, status: 401, code: 'ticket_key' };
    }

    // Check 4: Ed25519 signature verifies -> 400 ticket_invalid
    let sigOk = false;
    try {
      sigOk = verify(
        null,
        Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8'),
        keyEntry.publicKey,
        Buffer.from(parts[2], 'base64url'),
      );
    } catch {
      sigOk = false;
    }
    if (!sigOk) return { ok: false, status: 400, code: 'ticket_invalid' };

    // Check 5: iss, aud, via, kind, role, and claim types -> 400 ticket_invalid
    if (!this._validTicketClaims(claims)) {
      return { ok: false, status: 400, code: 'ticket_invalid' };
    }

    // Check 6: Time with 10 s leeway on both sides -> ticket_time then ticket_expired (401)
    if (claims.iat > now + 10 || claims.auth_time > claims.iat + 10) {
      return { ok: false, status: 401, code: 'ticket_time' };
    }
    if (claims.exp < now - 10 || claims.exp - claims.iat > 60 || claims.session_exp <= now) {
      return { ok: false, status: 401, code: 'ticket_expired' };
    }

    // Check 7: jti not seen before (BEFORE check 8!) -> 401 ticket_replayed
    if (this.seenJtis.has(claims.jti)) {
      return { ok: false, status: 401, code: 'ticket_replayed' };
    }
    this.seenJtis.set(claims.jti, Math.max(claims.exp + 10, now + 80));

    // Check 8: Pre-session & nonce -> 401 ticket_nonce or 401 presession_expired
    let tabMeta = {};
    const livePre = this.preSessions.get(claims.nonce);
    if (livePre) {
      if (!bindingCookie || livePre.binding !== bindingCookie) {
        // Must NOT consume another browser's pre-session!
        return { ok: false, status: 401, code: 'ticket_nonce' };
      }
      // Consume matching pre-session regardless of subsequent check outcome.
      this.preSessions.delete(claims.nonce);
      if (livePre.mode === 'tab') tabMeta = { route: livePre.route, return: livePre.return };
      if (livePre.expiresAt <= now) {
        return { ok: false, status: 401, code: 'presession_expired', ...tabMeta };
      }
      if (livePre.purpose !== claims.purpose) {
        return { ok: false, status: 401, code: 'ticket_nonce', ...tabMeta };
      }
    } else {
      const droppedStepUp = this.droppedStepUpReasons.get(claims.nonce);
      if (droppedStepUp && bindingCookie && droppedStepUp.binding === bindingCookie && droppedStepUp.expiresAt > now) {
        this.droppedStepUpReasons.delete(claims.nonce);
        if (droppedStepUp.mode === 'tab') tabMeta = { route: droppedStepUp.route, return: droppedStepUp.return };
        return { ok: false, status: droppedStepUp.status, code: droppedStepUp.code, ...tabMeta };
      }
      const expPre = this.expiredPreSessions.get(claims.nonce);
      if (expPre && bindingCookie && expPre.binding === bindingCookie && expPre.rememberUntil > now) {
        if (expPre.mode === 'tab') tabMeta = { route: expPre.route, return: expPre.return };
        return { ok: false, status: 401, code: 'presession_expired', ...tabMeta };
      }
      return { ok: false, status: 401, code: 'ticket_nonce' };
    }

    // Check 9: Tenant rule P4 -> 403 ticket_tenant
    const ticketTenant = claims.tenant ?? null;
    if (this.recordedTenant !== null) {
      if (ticketTenant === null || ticketTenant !== this.recordedTenant) {
        return { ok: false, status: 403, code: 'ticket_tenant', ...tabMeta };
      }
    }

    // Check 10: Step-up subject, live wrendns session, and action -> 403 ticket_subject
    let effectiveAction = null;
    if (claims.purpose === 'step_up') {
      if (
        !currentSession ||
        currentSession.source !== 'wrendns' ||
        currentSession.iss !== claims.iss ||
        currentSession.sub !== claims.sub ||
        currentSession.sid !== claims.sid
      ) {
        return { ok: false, status: 403, code: 'ticket_subject', ...tabMeta };
      }
      if (claims.step_up_action !== undefined && claims.step_up_action !== livePre.action) {
        return { ok: false, status: 403, code: 'ticket_subject', ...tabMeta };
      }
      // Effective action is ALWAYS taken from the pending step-up record (supports tab step-up!).
      effectiveAction = livePre.action ?? null;
    }

    // Check 11: Revocation (session_ended 401) then poll reach (poll_failing 503)
    const check11 = this._check11(claims.sid, claims.node, claims.iat);
    if (check11) {
      return { ok: false, status: check11.status, code: check11.code, ...tabMeta };
    }

    // Record tenant on first link (P4) only after all checks pass.
    if (this.recordedTenant === null && ticketTenant !== null) {
      this.recordedTenant = ticketTenant;
    }

    return {
      ok: true,
      claims,
      preSession: livePre,
      effectiveAction,
      tabMeta,
    };
  }

  _check11(sid, node, iat) {
    const now = this.nowSec();
    const ended = this.endedSessions.get(sid);
    if (ended && ended.rememberUntil > now && ended.at >= iat) {
      return { status: 401, code: 'session_ended' };
    }
    const ps = this.pollState.get(node);
    const refusing = this.tokenRefusing.has(node) || this.tokenWords.get(node) === 'refused_by_some';
    if (this.pairingNeeded || refusing || (ps && ps.failing)) {
      return { status: 503, code: 'poll_failing' };
    }
    return null;
  }

  _validTicketClaims(c) {
    if (c.iss !== this.issuer) return false;
    if (typeof c.aud !== 'string' || c.aud !== `wrendns-companion:${this.companionId}`) return false;
    if (typeof c.node !== 'string' || !NODE_RE.test(c.node)) return false;
    if (c.via !== 'lan' || c.kind !== 'user') return false;
    if (c.cip !== undefined || c.htm !== undefined || c.htu !== undefined) return false;
    if (typeof c.sub !== 'string' || !c.sub.startsWith('user:') || c.sub.length < 6) return false;
    if (c.name !== undefined && (typeof c.name !== 'string' || c.name.length < 1 || c.name.length > 64)) return false;
    if (c.email !== undefined && typeof c.email !== 'string') return false;
    if (c.tenant !== undefined && (typeof c.tenant !== 'string' || !TENANT_RE.test(c.tenant))) return false;
    if (!ROLES.has(c.role)) return false;
    if (!Array.isArray(c.perms) || !c.perms.every((p) => typeof p === 'string')) return false;
    if (!Array.isArray(c.amr) || c.amr.length === 0 || !c.amr.every((a) => AMR_VALUES.has(a))) return false;
    if (!Number.isInteger(c.auth_time) || !Number.isInteger(c.session_exp)) return false;
    if (!Number.isInteger(c.iat) || !Number.isInteger(c.exp)) return false;
    if (typeof c.sid !== 'string' || !ID22_RE.test(c.sid)) return false;
    if (typeof c.nonce !== 'string' || !ID22_RE.test(c.nonce)) return false;
    if (typeof c.jti !== 'string' || !ID22_RE.test(c.jti)) return false;
    if (c.purpose !== 'signin' && c.purpose !== 'step_up') return false;
    if (c.purpose === 'step_up') {
      if (!Number.isInteger(c.step_up_at)) return false;
      if (!Array.isArray(c.step_up_amr) || c.step_up_amr.length === 0 || !c.step_up_amr.every((a) => AMR_VALUES.has(a))) {
        return false;
      }
      if (c.step_up_action !== undefined && (typeof c.step_up_action !== 'string' || !ACTION_RE.test(c.step_up_action))) {
        return false;
      }
    }
    return true;
  }

  /**
   * POST /.well-known/wrendns-companion/v1/handoff (§7.14.3, §7.14.4, §7.14.6 P1/P2)
   */
  async handoff({ body, bindingCookie, sessionCookie }) {
    this._pruneStores();
    if (!this.enabled || this.removed) {
      return { status: 403, body: { error: 'Companion is not registered or is disabled.', code: 'not_registered' } };
    }
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return { status: 400, body: { error: 'Invalid handoff request.', code: 'bad_request' } };
    }

    // Confirm branch (P1 rule 4)
    if (body.confirm !== undefined) {
      if (body.ticket !== undefined || !['replace_local', 'keep_local'].includes(body.confirm) || typeof body.pending !== 'string' || !ID22_RE.test(body.pending)) {
        return { status: 400, body: { error: 'Invalid confirm request.', code: 'bad_request' } };
      }
      const pending = bindingCookie ? this.pendingReplacements.get(bindingCookie) : null;
      if (body.confirm === 'keep_local') {
        if (pending && pending.id === body.pending) this.pendingReplacements.delete(bindingCookie);
        return { status: 204, bindingCookie, body: null };
      }
      // replace_local
      if (!pending || pending.id !== body.pending || pending.expiresAt <= this.nowSec()) {
        const dropped = this.droppedPendingReasons.get(body.pending);
        if (dropped && bindingCookie && dropped.binding === bindingCookie && dropped.expiresAt > this.nowSec()) {
          this.droppedPendingReasons.delete(body.pending);
          const tabMeta = dropped.mode === 'tab' ? { route: dropped.route, return: dropped.return } : {};
          return {
            status: dropped.status,
            bindingCookie,
            body: { error: dropped.code, code: dropped.code, ...tabMeta },
          };
        }
        return {
          status: 409,
          bindingCookie,
          body: { error: 'No matching pending replacement.', code: 'nothing_pending' },
        };
      }
      this.pendingReplacements.delete(bindingCookie);
      const tabMeta = pending.mode === 'tab' ? { route: pending.route, return: pending.return } : {};
      if (pending.sessionExp <= this.nowSec()) {
        return {
          status: 401,
          bindingCookie,
          body: { error: 'The sign-in arrived too late. Reload.', code: 'ticket_expired', ...tabMeta },
        };
      }
      this.evaluatePollHealth();
      const check11 = this._check11(pending.sid, pending.node, pending.iat);
      if (check11) {
        return {
          status: check11.status,
          bindingCookie,
          body: { error: check11.code, code: check11.code, ...tabMeta },
        };
      }
      // Atomically delete local session and mint wrendns session.
      if (sessionCookie) this.sessions.delete(sessionCookie);
      const minted = this._mintWrendnsSession(pending.claims, pending.mode === 'tab' ? pending.return : null);
      return {
        status: 200,
        bindingCookie,
        sessionCookie: minted.cookieVal,
        body: this._handoffAnswer(minted.session, tabMeta),
      };
    }

    if (typeof body.ticket !== 'string') {
      return { status: 400, body: { error: 'Missing ticket.', code: 'bad_request' } };
    }

    const currentSession = this.getSessionByCookie(sessionCookie);
    const v = await this.verifyTicket(body.ticket, { bindingCookie, currentSession });
    if (!v.ok) {
      return {
        status: v.status,
        bindingCookie,
        body: { error: v.code, code: v.code, ...(v.route ? { route: v.route } : {}), ...(v.return ? { return: v.return } : {}) },
      };
    }

    const { claims, preSession, effectiveAction, tabMeta } = v;
    const now = this.nowSec();

    // Step-up updates live wrendns session in place (P2).
    if (claims.purpose === 'step_up') {
      currentSession.name = claims.name || claims.sub;
      currentSession.role = this.roleMap[claims.role] || claims.role;
      currentSession.perms = claims.perms;
      currentSession.amr = claims.amr;
      currentSession.authTime = claims.auth_time;
      currentSession.latestIat = claims.iat;
      currentSession.expiresAt = Math.min(claims.session_exp, currentSession.firstCreatedAt + this.maxSessionSeconds);
      currentSession.stepUp = {
        at: claims.step_up_at,
        amr: [...claims.step_up_amr],
        action: effectiveAction,
        used: false,
      };
      return {
        status: 200,
        bindingCookie,
        body: this._handoffAnswer(currentSession, tabMeta),
      };
    }

    // P1 rule 4: local session is NEVER replaced silently.
    if (currentSession && currentSession.source === 'local') {
      const pendingId = rand22();
      const pendingRec = {
        id: pendingId,
        binding: bindingCookie,
        sid: claims.sid,
        node: claims.node,
        iat: claims.iat,
        sessionExp: claims.session_exp,
        mode: preSession.mode,
        route: preSession.route,
        return: preSession.return,
        claims,
        expiresAt: now + 300,
      };
      this.pendingReplacements.set(bindingCookie, pendingRec);
      this._noteNodeActive(claims.node);
      return {
        status: 409,
        bindingCookie,
        body: {
          error: `You are signed in to ${this.label} as ${currentSession.name}. Continue as ${claims.name || claims.sub}, signed in through WrenDNS?`,
          code: 'local_session',
          pending: pendingId,
          label: this.label,
          local_name: currentSession.name,
          wrendns_name: claims.name || claims.sub,
          expires_in: 300,
        },
      };
    }

    // P1 rule 3: same user key (iss, sub) + same sid updates in place without rotating cookie.
    if (
      currentSession &&
      currentSession.source === 'wrendns' &&
      currentSession.iss === claims.iss &&
      currentSession.sub === claims.sub &&
      currentSession.sid === claims.sid
    ) {
      currentSession.name = claims.name || claims.sub;
      currentSession.role = this.roleMap[claims.role] || claims.role;
      currentSession.perms = claims.perms;
      currentSession.amr = claims.amr;
      currentSession.authTime = claims.auth_time;
      currentSession.latestIat = claims.iat;
      currentSession.expiresAt = Math.min(claims.session_exp, currentSession.firstCreatedAt + this.maxSessionSeconds);
      if (preSession.mode === 'tab' && preSession.return) currentSession.return = preSession.return;
      return {
        status: 200,
        bindingCookie,
        body: this._handoffAnswer(currentSession, tabMeta),
      };
    }

    // P1 rule 2: new wrendns session (replaces any prior wrendns session).
    if (sessionCookie) this.sessions.delete(sessionCookie);
    const minted = this._mintWrendnsSession(claims, preSession.mode === 'tab' ? preSession.return : null);
    return {
      status: 200,
      bindingCookie,
      sessionCookie: minted.cookieVal,
      body: this._handoffAnswer(minted.session, tabMeta),
    };
  }

  _mintWrendnsSession(claims, tabReturn) {
    const now = this.nowSec();
    const cookieVal = randomBytes(24).toString('base64url');
    const session = {
      source: 'wrendns',
      iss: claims.iss,
      sub: claims.sub,
      userKey: `${claims.iss}\0${claims.sub}`,
      node: claims.node,
      sid: claims.sid,
      name: claims.name || claims.sub,
      role: this.roleMap[claims.role] || claims.role,
      perms: claims.perms,
      amr: claims.amr,
      authTime: claims.auth_time,
      latestIat: claims.iat,
      firstCreatedAt: now,
      expiresAt: Math.min(claims.session_exp, now + this.maxSessionSeconds),
      return: tabReturn || null,
      stepUp: null,
    };
    this.sessions.set(cookieVal, session);
    this._noteNodeActive(claims.node);
    return { cookieVal, session };
  }

  _handoffAnswer(session, tabMeta) {
    return {
      source: 'wrendns',
      name: session.name,
      sid: session.sid,
      role: session.role,
      expires_at: new Date(session.expiresAt * 1000).toISOString(),
      ...tabMeta,
    };
  }

  /**
   * POST /.well-known/wrendns-companion/v1/end (§7.14.3)
   */
  endSession({ body, sessionCookie }) {
    if (!body || typeof body !== 'object' || typeof body.sid !== 'string' || !ID22_RE.test(body.sid)) {
      return { status: 400, body: { error: 'Invalid sid.', code: 'bad_request' } };
    }
    const s = this.getSessionByCookie(sessionCookie);
    if (s && s.source === 'wrendns' && s.sid === body.sid) {
      this.sessions.delete(sessionCookie);
      return { status: 204, clearSessionCookie: true, body: null };
    }
    return { status: 204, clearSessionCookie: false, body: null };
  }

  /**
   * Stage 2 (§8.5) per-request assertion verifier — for testing Stage 2 vectors only.
   */
  verifyStage2Assertion(assertion, { method, target }) {
    const now = this.nowSec();
    const parsed = parseExactJws(assertion, 'wrendns-companion-assertion+jwt', 4096);
    if (!parsed) return { ok: false, code: 'assertion_invalid' };
    const { parts, header, claims } = parsed;
    const keyEntry = this._findKey(header.kid);
    if (!keyEntry || keyEntry.jwk.node !== claims.node || !this.members.has(claims.node)) {
      return { ok: false, code: 'assertion_key' };
    }
    if (!verify(null, Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8'), keyEntry.publicKey, Buffer.from(parts[2], 'base64url'))) {
      return { ok: false, code: 'assertion_invalid' };
    }
    if (
      claims.iss !== this.issuer ||
      claims.aud !== `wrendns-companion:${this.companionId}` ||
      claims.htm !== method ||
      claims.htu !== target ||
      !ROLES.has(claims.role)
    ) {
      return { ok: false, code: 'assertion_invalid' };
    }
    if (claims.iat > now + 10 || claims.exp < now - 10 || claims.exp - claims.iat > 30) {
      return { ok: false, code: 'assertion_time' };
    }
    return { ok: true, claims };
  }
}

// ============================================================================================
// Section 18.2 (REQ: API-920): what of a node's traffic is expected from its node facts
// ============================================================================================

const TRANSPORTS = {
  udp: ['udp'],
  tcp: ['tcp'],
  tls: ['tcp'],
  https: ['tcp'],
  h3: ['udp'],
  quic: ['udp'],
  dnscrypt: ['udp', 'tcp'],
  recursive: ['udp', 'tcp'],
};
const TRAFFIC_KINDS = new Set([
  'name_lookup',
  'certificate_check',
  'record_check',
  'dns_update',
  'network_dns_check',
  'listener_probe',
  'root_zone_copy',
]);

/**
 * Whether an outbound flow of a node is its stated normal work. `facts` is the last answer of that
 * node, or null once it has lapsed with the pairing. `flow`: `{ from, to, toName?, port, transport }`.
 * A companion still shows such a flow, marked as expected.
 */
export function expectedByNodeFacts(facts, flow, now = Date.now()) {
  if (!facts || now > Date.parse(facts.time) + facts.valid_for_s * 1000) return false;
  const held = facts.shared_addresses.filter((s) => s.held).map((s) => s.address);
  if (![...facts.addresses, ...held].includes(flow.from)) return false;
  const plain = flow.transport === 'udp' || flow.transport === 'tcp';
  // From the root servers: every name server, on port 53 only.
  if (facts.resolves_from_root && flow.port === 53 && plain) return true;
  const upstream = facts.upstreams.some(
    (u) =>
      !u.through_proxy &&
      (TRANSPORTS[u.protocol] ?? []).includes(flow.transport) &&
      u.port === flow.port &&
      u.addresses.includes(flow.to),
  );
  const other = facts.dns_traffic.some(
    (t) => TRAFFIC_KINDS.has(t.kind) && t.servers.some((s) => s.port === flow.port && s.addresses.includes(flow.to)),
  );
  const link = facts.links.some(
    (l) => l.kind === 'cloud_tunnel' && l.host === flow.toName && l.port === flow.port && flow.transport === 'tcp',
  );
  return upstream || (other && plain) || link;
}
