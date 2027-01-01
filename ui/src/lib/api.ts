// Typed client for /api/v1 (types generated from docs/api/openapi.json: `npm run types`).
// REQ: API-005 — the UI uses only the public API, the same one scripts and agents use.

import type { components } from './api-types';
import { identityChange } from './identity-change';

export type S = components['schemas'];
export type Problem = S['Problem'];

/** The first `code` names a field the server's detail quotes in backticks (`token_file`). */
// `<redacted>` is the marker for a kept value, never a field, so it is skipped (ADR-927 §4).
const fieldIn = (detail: string): string => {
  const f = [...detail.matchAll(/`([^`]+)`/g)].map((m) => m[1]).find((t) => t !== '<redacted>');
  return f ? ` \`${f}\`` : '';
};

/**
 * REQ: API-014, API-015 (T24.16, ADR-926 §3, ADR-927) — a kept credential that must be entered again.
 * The server's detail says which of three cases it is, and the sentence follows the case: a check
 * never uses a stored value; there is no stored value to keep; or the destination changed.
 */
function reentry(d: string): string {
  if (/never uses stored values/.test(d)) {
    return "A check can't use a stored credential. Enter it in the draft to check it, or save the upstream unchanged and check it from the Upstreams page.";
  }
  const field = fieldIn(d);
  // Headers and arguments have no field in the forms: only wrendns ctl or the file can enter them.
  const how = /`(headers|args)/.test(d)
    ? "This form can't enter it: change it with wrendns ctl, or in the configuration file."
    : 'Enter it again on this form (an admin does this).';
  if (/no stored value to keep/.test(d)) return `The stored credential${field} has no value to keep. ${how}`;
  return `The stored credential${field} isn't kept, because this entry now points somewhere else. ${how}`;
}

/**
 * REQ: API-015, API-014 (T24.16, ADR-926) — the sentence a person reads for a problem code. The
 * server's own detail stays on `ApiError.detail` (a check of what it said). A code not listed here
 * reads as the server's detail.
 */
const READABLE: Record<string, (detail: string) => string> = {
  path_not_allowed: (d) =>
    `That file path can't be used${fieldIn(d)}: WrenDNS won't read from there. Pick another path, or set it in the configuration file on this node.`,
  set_by_file: (d) =>
    `The configuration file sets${fieldIn(d) || ' this credential'}, and it wins over the UI and the API. Change it in the file.`,
  credential_reentry_required: (d) => reentry(d),
  // The compatibility gate names the member (`node X runs version V, which does not know ...`).
  upgrade_required: (d) => {
    const m = /^node (\S+) .*which does not know secrets of the `pem` kind/.exec(d);
    if (m) return `node ${m[1]} does not know PEM secrets yet; upgrade it first. DNS is unaffected.`;
    // REQ: API-905 (T40.13, review) - a feature gate (dnstap, access ...) names the member and the
    // setting itself: the server's words are the sentence.
    if (/^node \S+ .*does not know /.test(d)) return d;
    return 'This change touches a credential, and this node is too old to send it to the primary. Upgrade this node, or make the change on the primary.';
  },
  secret_missing: (d) =>
    `A reference names a secret this node doesn't store${fieldIn(d)}. Store the secret first under Settings → Integrations & secrets, or pick one that exists.`,
  // The server's detail names the entries and nodes that use it, so it stays in the sentence.
  secret_in_use: (d) => `The secret is still in use, so it isn't deleted: ${d}`,
  secrets_locked: () =>
    "The secrets on this node can't be read, so they can't be changed. Check the secrets key under Settings → Integrations & secrets.",
  insecure_transport: () =>
    'A secret is only sent over HTTPS, or from this node itself. Open this page over HTTPS to change it.',
  reauth_required: () =>
    'This needs a sign-in from the last 10 minutes. Confirm your password to go on.',
  // REQ: API-902 (T27.13, ADR-956) — the guarded framework's refusals, in words.
  guarded_change_pending: () =>
    'This node already has a guarded change in progress. Confirm or cancel it (or wait for its window to end) first.',
  labels_changed: () => "The inventory's labels changed since the page was loaded (a new hash key or privacy level). Reload the inventory and choose the record again.",
  preview_stale: () => 'The value, the configuration or the preview changed since you reviewed it. Review the change again.',
  restarting: () => 'The node is restarting. Guarded changes wait until it is back.',
  no_supervisor: () =>
    "Nothing is declared to start this node again, so it won't restart itself. Restart it yourself, then it applies the staged change.",
  agent_not_allowed: () => 'Guarded settings are for people: an admin changes them here, or in the configuration file.',
  would_disconnect_you: () => 'That change would cut you off: the node would have no API or DNS listener, or lose the one you are using.',
  primary_unreachable: () => "This node can't reach the cluster's primary to record the change, so it wasn't kept.",
  // REQ: API-904 (T27.14g) - the server's reason is the sentence (a failed test query names the address); the
  // window runs on, so the admin can try again or confirm at the node itself.
  relay_refused: (d) => `The confirm through the primary was refused: ${d}. The change is still pending and rolls back when the time runs out.`,
  not_primary: (d) => `Only the primary forwards a change for another node. ${d}`,
  lists_not_here: () => "This node doesn't download lists. Ask a node that does.",
  // REQ: DSC-004 (T25.6) — the SNMP Test runs on the designated node.
  discovery_not_here: () =>
    "This node doesn't run the network inventory's SNMP poller. Open this page on the designated node to test an agent.",
};

/** An API error (RFC 9457 problem+json). `message` reads as a sentence; `detail` is the server's text. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly hint?: string;
  readonly detail: string;
  /** REQ: API-910 (ADR-1124 point 19) — the code's own reason, where it has several (`reauth_failed`, `update_blocked`). */
  readonly reason?: string;
  /** The field at fault (`invalid_parameter`). */
  readonly field?: string;
  /** Seconds from a 429's `Retry-After`. */
  readonly retryAfter?: number;
  constructor(p: Partial<Problem> & { status: number; retryAfter?: number }) {
    const detail = p.detail ?? p.title ?? `HTTP ${p.status}`;
    const readable = p.code ? READABLE[p.code] : undefined;
    super(readable ? readable(detail) : detail);
    this.detail = detail;
    this.status = p.status;
    this.code = p.code ?? 'internal';
    // A header or an argument has no field in the form, and the sentence already says how to enter it:
    // the server's hint ("send the value itself") would contradict it, so it isn't kept.
    this.hint = p.code === 'credential_reentry_required' && /`(headers|args)/.test(detail) ? undefined : (p.hint ?? undefined);
    this.reason = p.reason ?? undefined;
    this.field = p.field ?? undefined;
    this.retryAfter = p.retryAfter;
  }
}

let csrf: string | undefined;
let onSignedOut: (() => void) | undefined;

/** The session's CSRF token, sent as `X-CSRF-Token` on every change. */
export function setCsrf(token: string | undefined) {
  csrf = token;
}

/** Called when a request finds the session gone (expired, signed out elsewhere). */
export function whenSignedOut(f: () => void) {
  onSignedOut = f;
}

type Query = Record<string, string | number | boolean | undefined | null>;

function qs(q?: Query): string {
  if (!q) return '';
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) {
    if (v !== undefined && v !== null && v !== '') p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : '';
}

/**
 * REQ: CLU-003 (ADR-045, owner decision 2026-12-29) — asks the user for their password. `why` is the refusal to
 * show (no password yet, a wrong one, a lockout), `what` the change that they confirm.
 */
export type PasswordAsk = (why: ApiError, what: string) => Promise<{ password: string } | 'cancelled' | 'replaced'>;
let askPassword: PasswordAsk | undefined;
/** Called once by the app's password dialog. */
export function whenPasswordNeeded(f: PasswordAsk | undefined) {
  askPassword = f;
}

type CallOptions = {
  query?: Query;
  body?: unknown;
  raw?: Blob;
  headers?: Record<string, string>;
  onHeaders?: (h: Headers) => void;
  /** The name of the user that a user ID in the path stands for. */
  who?: string;
  /** Where a page keeps the password while it is open, so that several changes ask once. Never stored. */
  keep?: PasswordKept;
};
export type PasswordKept = { password?: string };

const withPassword = (opts: CallOptions, password: string): CallOptions => ({
  ...opts,
  headers: { ...opts.headers, 'x-wrendns-password': btoa(String.fromCharCode(...new TextEncoder().encode(password))) },
});
/** The primary refused the password itself: a wrong one, or too many of them. */
const passwordRefused = (e: ApiError) => e.code === 'password_required' || (e.status === 429 && /failed sign-ins/.test(e.detail));

const NOT_CONFIRMED = {
  cancelled: 'Not confirmed with your password. Nothing was changed.',
  replaced: 'Not confirmed: another change asked for your password before this one was confirmed. Nothing was changed. Try this one again.',
};

/**
 * One request. On a node that isn't the primary, a change that gives admin rights is answered with
 * `password_required`: the user is asked, and the same request goes out again with their password. The
 * form that made it only waits, so it keeps what was typed. A wrong password or a lockout asks again.
 * Only for the changes `identityChange` knows: no other request is ever sent with a password.
 */
async function call<T>(method: string, path: string, opts: CallOptions = {}): Promise<T> {
  const what = identityChange(method, path, opts.body, opts.who);
  const kept = what === null ? undefined : opts.keep?.password;
  try {
    return await send<T>(method, path, kept === undefined ? opts : withPassword(opts, kept));
  } catch (first) {
    if (!(first instanceof ApiError) || first.code !== 'password_required' || !askPassword) throw first;
    if (what === null) throw first;
    if (opts.keep) opts.keep.password = undefined;
    let why = first;
    for (;;) {
      const answer = await askPassword(why, what);
      if (typeof answer === 'string') throw new ApiError({ status: why.status, code: 'password_required', detail: NOT_CONFIRMED[answer] });
      try {
        const done = await send<T>(method, path, withPassword(opts, answer.password));
        if (opts.keep) opts.keep.password = answer.password;
        return done;
      } catch (e) {
        // A page that keeps the password has limits of its own (wrong codes): only the sign-in's ask again.
        const again = e instanceof ApiError && (opts.keep ? passwordRefused(e) : e.code === 'password_required' || e.status === 429);
        if (!again) {
          // Another refusal of the primary comes after its check of the password.
          if (opts.keep && e instanceof ApiError && e.status >= 400 && e.status < 500) opts.keep.password = answer.password;
          throw e;
        }
        why = e;
      }
    }
  }
}

async function send<T>(
  method: string,
  path: string,
  opts: CallOptions,
): Promise<T> {
  const headers: Record<string, string> = { accept: 'application/json', ...opts.headers };
  if (opts.raw) headers['content-type'] = 'application/octet-stream';
  else if (opts.body !== undefined) headers['content-type'] = 'application/json';
  if (method !== 'GET' && csrf) headers['x-csrf-token'] = csrf;
  let res: Response;
  try {
    res = await fetch(`/api/v1${path}${qs(opts.query)}`, {
      method,
      headers,
      credentials: 'same-origin',
      body: opts.raw ?? (opts.body === undefined ? undefined : JSON.stringify(opts.body)),
    });
  } catch {
    throw new ApiError({ status: 0, code: 'unavailable', detail: 'cannot reach the server' });
  }
  if (res.ok) opts.onHeaders?.(res.headers);
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  let json: unknown;
  try {
    json = text ? JSON.parse(text) : undefined;
  } catch {
    json = undefined;
  }
  if (!res.ok) {
    const p = (json ?? {}) as Partial<Problem>;
    const wait = Number(res.headers.get('retry-after'));
    const err = new ApiError({ ...p, status: res.status, detail: p.detail ?? (text || res.statusText), retryAfter: wait > 0 ? wait : undefined });
    if (res.status === 401 && err.code === 'unauthorized' && !path.startsWith('/auth/') && !/\/(totp\/enable|passkeys\/finish)$/.test(path)) onSignedOut?.();
    throw err;
  }
  return json as T;
}

/** REQ: AGT-901, API-913 (T59.3) — POST returning an SSE stream (`text/event-stream`), throwing `ApiError` on non-2xx. */
export async function assistantStreamFetch(path: string, body: unknown, signal?: AbortSignal): Promise<Response> {
  const headers: Record<string, string> = {
    accept: 'text/event-stream, application/json',
    'content-type': 'application/json',
  };
  if (csrf) headers['x-csrf-token'] = csrf;
  let res: Response;
  try {
    res = await fetch(`/api/v1${path}`, {
      method: 'POST',
      headers,
      credentials: 'same-origin',
      body: JSON.stringify(body),
      signal,
    });
  } catch (e) {
    if (signal?.aborted) throw e;
    throw new ApiError({ status: 0, code: 'unavailable', detail: 'cannot reach the server' });
  }
  if (!res.ok) {
    const text = await res.text();
    let json: unknown;
    try {
      json = text ? JSON.parse(text) : undefined;
    } catch {
      json = undefined;
    }
    const p = (json ?? {}) as Partial<Problem>;
    const wait = Number(res.headers.get('retry-after'));
    const err = new ApiError({ ...p, status: res.status, detail: p.detail ?? (text || res.statusText), retryAfter: wait > 0 ? wait : undefined });
    if (res.status === 401 && err.code === 'unauthorized') onSignedOut?.();
    throw err;
  }
  return res;
}

/** A random Idempotency-Key (getRandomValues also works on plain-HTTP LAN addresses). */
function newKey(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
}

/** REQ: API-910 (design 8.1) — what an OIDC admin's fresh sign-in is for: one start, Retry or Continue. */
export type UpdateOidcBegin = {
  operation: 'start' | 'retry' | 'skip';
  planId?: string;
  node?: string;
  bakeSecs?: number;
  reason?: string;
  acknowledgeDnsGap?: boolean;
};

/** REQ: OBS-902 (T26.10) - the editions of the GeoIP database (`[map.geoip] databases`). */
export type GeoipEdition = 'country' | 'city' | 'network_owner';

export type EntryPath = 'upstreams' | 'upstream-groups' | 'lists' | 'groups' | 'alerts/destinations' | 'alerts/rules' | 'schedules' | 'anomaly-mutes' | 'ratelimit' | 'exclusions' | 'simulate-settings' | 'cluster/rollout-settings' | 'special-names' | 'local-settings' | 'clients-settings' | 'map-settings' | 'discovery-settings' | 'cmdb-settings' | 'cmdb-feed-settings' | 'identify-settings' | 'sinks' | 'cache-settings' | 'support-settings' | 'updates-settings' | 'dnssec-settings' | 'filter-settings' | 'drill-settings' | 'access-settings' | 'slo-settings' | 'probe-settings' | 'upstream-check-settings' | 'edns-settings' | 'anomaly-settings' | 'qlog-settings' | 'metrics-settings' | 'dnstap-settings';

/** REQ: API-007 (T23.9) — a backup made through the API. */
export type BackupResult = { blob: Blob; name: string; secrets: 'included' | 'omitted'; count: number; warnings: string[] };

/** REQ: OPS-011 — a support package's manifest (`MANIFEST.json`). */
export type SupportManifest = {
  created: string;
  level: string;
  files?: { path: string; collector: string; bytes: number; status: 'ok' | 'truncated' | 'missing'; note?: string; redactions?: Record<string, number> }[];
  redactions: Record<string, number>;
  config_fields_removed?: string[];
  config_fields_unclassified?: string[];
  notes: string[];
  /** REQ: OPS-011 (ADR-172) — a cluster package's manifest lists the nodes (each with its own manifest in the archive), not files. */
  kind?: 'cluster';
  nodes?: { node: string; status: 'ok' | 'missing'; note?: string; files: number; bytes: number }[];
};

/** The package's `MANIFEST.json`, read from the archive itself: the first entry of the tar. */
async function manifestOf(archive: Blob): Promise<SupportManifest> {
  const tar = await new Response(archive.stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer();
  const head = new Uint8Array(tar, 0, 512);
  const field = (from: number, to: number) => new TextDecoder().decode(head.subarray(from, to)).replace(/\x00.*$/s, '').trim();
  if (field(0, 100) !== 'MANIFEST.json') throw new ApiError({ status: 0, code: 'internal', detail: 'the package has no manifest' });
  const size = parseInt(field(124, 136), 8);
  return JSON.parse(new TextDecoder().decode(new Uint8Array(tar, 512, size))) as SupportManifest;
}

/** A request whose answer is a file: the response, once it is known to be a success. */
async function callFile(method: string, path: string, body: unknown): Promise<Response> {
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  if (method !== 'GET' && csrf) headers['x-csrf-token'] = csrf;
  let res: Response;
  try {
    res = await fetch(`/api/v1${path}`, {
      method,
      headers,
      credentials: 'same-origin',
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError({ status: 0, code: 'unavailable', detail: 'cannot reach the server' });
  }
  if (!res.ok) {
    const text = await res.text();
    let p: Partial<Problem> = {};
    try {
      p = JSON.parse(text) as Partial<Problem>;
    } catch {
      // Not problem+json: the status text will do.
    }
    throw new ApiError({ ...p, status: res.status, detail: p.detail ?? (text || res.statusText) });
  }
  return res;
}

const enc = encodeURIComponent;
const hs = (s: string, p = '') => `/cloud/hosted/subjects/${enc(s)}${p}`;
const get = <T>(path: string, query?: Query) => call<T>('GET', path, { query });
const post = <T>(path: string, body?: unknown) => call<T>('POST', path, { body: body ?? {} });
const del = <T>(path: string, query?: Query) => call<T>('DELETE', path, { query });
const idem = (dry?: boolean, extra?: Record<string, string>) => ({
  ...(dry ? {} : { 'idempotency-key': newKey() }),
  ...extra,
});
const putCfg = <T = S['ConfigChange']>(
  path: string,
  body: unknown,
  dryRun = false,
  simulate?: string,
  extra?: Record<string, string>,
) =>
  call<T>('PUT', path, {
    body,
    query: { dryRun: dryRun || undefined, simulate: dryRun ? simulate : undefined },
    headers: idem(dryRun, extra),
  });
const delCfg = <T = S['ConfigChange']>(
  path: string,
  dryRun = false,
  query?: Query,
  extra?: Record<string, string>,
) =>
  call<T>('DELETE', path, {
    query: { dryRun: dryRun || undefined, ...query },
    headers: idem(dryRun, extra),
  });

/** REQ: API-007 (T24.18, ADR-940) — one Pi-hole import item: what it would do, and why not. */
export type PiholeItem = { kind: string; name: string; action: 'add' | 'change' | 'skip'; reason: string; detail: string };

/** REQ: API-007, ADR-941 — the comparison of a sample through a Pi-hole and WrenDNS. */
export type PiholeCompare = {
  names: number;
  agree: number;
  differences: { name: string; qtype: string; pihole: { rcode: string; values: string[] }; wrendns: { rcode: string; values: string[] } }[];
  errors: string[];
};

/** REQ: API-007 (T24.18) — a preview: a plan the same admin applies, with its counts. */
export type PiholePreview = {
  planId: string;
  expiresUnixSeconds: number;
  configVersion: number;
  source: string;
  counts: string;
  summary: { add: number; change: number; skip: number; samples: number };
  items: PiholeItem[];
  itemsTotal: number;
  notes: string[];
  compare: PiholeCompare | null;
};

/** REQ: API-007 (T24.18) — what applying a plan changed. */
export type PiholeApplied = {
  applied: boolean;
  configVersion: number;
  added: number;
  changed: number;
  skipped: number;
  entries: number;
  counts: string;
  source: string;
};

export const api = {
  // REQ: API-005 (T24.10, ADR-961) — the Pi-hole compatible API: admins turn it on and make its token
  // (shown once). Agents may read the status; nothing here is an agent's to change.
  piholeApi: () => get<S['PiholeApiStatus']>('/pihole-api'),
  setPiholeApi: (b: S['PiholeApiSettings']) => call<S['PiholeApiStatus']>('PUT', '/pihole-api', { body: b }),
  newPiholeToken: () => post<S['PiholeApiToken']>('/pihole-api/token'),
  revokePiholeToken: () => del<S['PiholeApiStatus']>('/pihole-api/token'),
  // REQ: API-007 (T24.18, ADR-940) — importing a Pi-hole export: admins only. The file is the body;
  // nothing changes until its plan is applied.
  piholePreview: (file: Blob, q: { compare?: string; wrendns?: string; samples?: string } = {}) =>
    call<PiholePreview>('POST', '/import/pihole', { raw: file, query: q }),
  piholeApply: (planId: string) => post<PiholeApplied>(`/import/pihole/plans/${enc(planId)}/apply`),
  piholeDiscard: (planId: string) => del<{ discarded: boolean }>(`/import/pihole/plans/${enc(planId)}`),
  // REQ: API-903 (T40.10) — the same for an unbound.conf and the files it includes.
  unboundPreview: (files: S['UnboundFile'][]) =>
    call<PiholePreview>('POST', '/import/unbound', { raw: new Blob([JSON.stringify({ files })]) }),
  unboundApply: (planId: string) => post<PiholeApplied>(`/import/unbound/plans/${enc(planId)}/apply`),
  unboundDiscard: (planId: string) => del<{ discarded: boolean }>(`/import/unbound/plans/${enc(planId)}`),
  // Sign-in (API-003)
  status: () => get<S['AuthStatus']>('/auth/status'),
  setup: (b: S['SetupRequest']) => post<S['LoginResponse']>('/auth/setup', b),
  login: (b: S['LoginRequest']) => post<S['LoginResponse']>('/auth/login', b),
  logout: () => post<S['LogoutResult'] | undefined>('/auth/logout'),
  me: () => get<S['Me']>('/auth/me'),
  changePassword: (b: S['PasswordChange']) => post<void>('/auth/password', b),
  totpSetup: () => post<S['TotpSetup']>('/auth/totp/setup'),
  totpEnable: (code: string) => post<S['RecoveryCodes']>('/auth/totp/enable', { code }),
  totpDisable: (password: string) => post<void>('/auth/totp/disable', { password }),
  tokens: () => get<S['Listed_TokenInfo']>('/tokens'),
  // REQ: API-016 (T23.8) — router integrations: the list with each router's status, an admin's
  // writes, and the admin's checks of a draft (one read, nothing saved).
  routers: () => get<S['RouterList']>('/routers'),
  putRouter: (name: string, b: Record<string, unknown>) => call<unknown>('PUT', `/routers/${enc(name)}`, { body: b }),
  deleteRouter: (name: string) => del<unknown>(`/routers/${enc(name)}`),
  checkRouter: (b: Record<string, unknown>) => post<S['RouterCheck']>('/checks/router', b),
  routerCertificate: (url: string) => post<S['RouterCertificate']>('/checks/router-certificate', { url }),
  // REQ: DSC-001, API-901 (T50.1, T50.2; ADR-1135) — admin-only encrypted UniFi config backups.
  routerConfigBackups: (name: string) => get<S['DeviceBackupListResponse']>(`/routers/${enc(name)}/config-backups`),
  routerConfigBackupDiff: (name: string, device: string, from: number, to: number) =>
    get<S['DeviceBackupDiffResponse']>(`/routers/${enc(name)}/config-backups/diff?device=${enc(device)}&from=${from}&to=${to}`),
  snapshotRouterConfigBackup: (name: string) =>
    post<S['DeviceBackupSnapshotResponse']>(`/routers/${enc(name)}/config-backups/snapshot`, {}),
  deleteRouterConfigBackups: (name: string) =>
    del<S['DeviceBackupDeleteResponse']>(`/routers/${enc(name)}/config-backups`),
  // REQ: API-016 (T23.10) — OIDC sign-in providers (admins): the list with each one's status on this
  // node, and the writes (the client secret is a stored name, never a value).
  oidcProviders: () => get<S['OidcProviderList']>('/oidc-providers'),
  putOidcProvider: (id: string, b: Record<string, unknown>) => call<unknown>('PUT', `/oidc-providers/${enc(id)}`, { body: b }),
  deleteOidcProvider: (id: string) => del<unknown>(`/oidc-providers/${enc(id)}`),
  // REQ: DNS-006, OPS-011, OPS-012 (T27.2, T27.11, ADR-1006) — a node's own sections (cache, support,
  // updates) with the fields the files set and whether a restart is pending. No node: this node.
  nodeSettings: (node?: string | null) =>
    get<S['NodeSettings']>(node ? `/node-settings/${enc(node)}` : '/node-settings'),
  // REQ: API-016, OBS-010, OBS-006 (T23.11) — event sinks (written through `putEntry`/`deleteEntry` on
  // `sinks`) and the OTLP export: what this node runs, and the admin's write of the one OTLP entry.
  sinks: () => get<S['SinkList']>('/sinks'),
  otlp: () => get<S['OtlpEntry']>('/otlp'),
  putOtlp: (b: Record<string, unknown>, dryRun = false) => putCfg('/otlp/default', b, dryRun),
  deleteOtlp: () => delCfg('/otlp/default'),
  // REQ: OBS-035 (T14.13) — wall displays.
  displays: () => get<S['Listed_DisplayInfo']>('/displays'),
  createDisplay: (b: S['CreateDisplay']) => post<S['NewDisplay']>('/displays', b),
  revokeDisplay: (id: string) => del<void>(`/displays/${enc(id)}`),
  openDisplay: (b: S['OpenDisplay']) => post<S['DisplayOpened']>('/auth/display', b),
  createToken: (b: S['CreateToken']) => post<S['NewToken']>('/tokens', b),
  deleteToken: (id: string) => del<void>(`/tokens/${enc(id)}`),
  users: () => get<S['Listed_UserInfo']>('/users'),
  createUser: (b: S['CreateUser']) => post<S['UserInfo']>('/users', b),
  updateUser: (id: number, b: S['UpdateUser'], who?: string) => call<S['UserInfo']>('PATCH', `/users/${id}`, { body: b, who }),
  deleteUser: (id: number) => del<void>(`/users/${id}`),
  // REQ: API-004 (T36.3) — built-in and custom RBAC roles.
  roles: () => get<S['RoleList']>('/roles'),
  role: (name: string) => get<S['RoleInfo']>(`/roles/${enc(name)}`),
  createRole: (b: S['CreateRoleRequest']) => post<S['RoleInfo']>('/roles', b),
  updateRole: (name: string, b: S['UpdateRoleRequest']) => call<S['RoleInfo']>('PATCH', `/roles/${enc(name)}`, { body: b }),
  deleteRole: (name: string) => del<void>(`/roles/${enc(name)}`),
  userTokens: (id: number) => get<S['Listed_TokenInfo']>(`/users/${id}/tokens`),
  revokeUserToken: (id: number, token: string) => del<void>(`/users/${id}/tokens/${enc(token)}`),
  audit: (q: { action?: string; cursor?: string; limit?: number }) => get<S['AuditPage']>('/audit', q),
  auditVerify: () => get<S['AuditVerify']>('/audit/verify'),

  // Data (API-001)
  info: () => get<S['SystemInfo']>('/system/info'),
  // REQ: OBS-902 (T26.7) — an admin dismisses a one-time notice (kept on the node, for that admin).
  dismissNotice: (id: string) => call<void>('POST', `/system/notices/${enc(id)}/dismiss`),
  // REQ: AGT-007 (T7.1) — agents' plans; operators approve or reject them.
  plans: () => get<S['Items_Plan']>('/plans'),
  approvePlan: (id: string) => post<S['Plan']>(`/plans/${enc(id)}/approve`),
  rejectPlan: (id: string) => post<S['Plan']>(`/plans/${enc(id)}/reject`),
  // REQ: OPS-011 (ADR-156) — a support package (admin): what it would hold, the archive, its map.
  supportPreview: (b: S['SupportPackageRequest']) =>
    call<SupportManifest>('POST', '/system/support-package', { body: b, query: { dryRun: true } }),
  supportPackage: async (b: S['SupportPackageRequest']) => {
    const res = await callFile('POST', '/system/support-package', b);
    const name = /filename="([^"]+)"/.exec(res.headers.get('content-disposition') ?? '')?.[1] ?? 'wrendns-support.tar.gz';
    const blob = await res.blob();
    return { blob, name, id: res.headers.get('x-support-package-id') ?? undefined, manifest: await manifestOf(blob) };
  },
  supportMap: async (id: string) => (await callFile('GET', `/system/support-package/${enc(id)}/map`, undefined)).blob(),
  // REQ: API-007 (T23.9, ADR-903 §8) — a backup. With a passphrase the stored secrets are in it,
  // encrypted; the answer says how many went in, or were left out, and what to know.
  backup: async (b: { includeQlog?: boolean; passphrase?: string }): Promise<BackupResult> => {
    const res = await callFile('POST', '/backup', b);
    const name = /filename="([^"]+)"/.exec(res.headers.get('content-disposition') ?? '')?.[1] ?? 'wrendns.ttbk';
    const m = /^(included|omitted); count=(\d+)$/.exec(res.headers.get('x-wrendns-backup-secrets') ?? '');
    const warnings = (res.headers.get('x-wrendns-backup-warnings') ?? '').split(' | ').filter(Boolean);
    return { blob: await res.blob(), name, secrets: (m?.[1] as 'included' | 'omitted' | undefined) ?? 'omitted', count: Number(m?.[2] ?? 0), warnings };
  },
  // REQ: API-902 (T27.13, ADR-956) — guarded changes: what is guarded and pending (no value is in it),
  // the dry run, the change, and the two ends of a confirmation window. Admin sessions only.
  guarded: () => get<S['GuardedStatus']>('/guarded'),
  guardedPreview: (id: string, b: { node?: string; value?: unknown; options?: unknown }) =>
    post<S['GuardedPreview']>(`/guarded/${enc(id)}/preview`, b),
  guardedApply: (
    id: string,
    b: { previewId: string; confirm: string; reason?: string; value?: unknown; options?: unknown; node?: string; acknowledge?: string[] },
  ) => post<S['GuardedApplied']>(`/guarded/${enc(id)}`, b),
  guardedConfirm: (pending: string, confirmToken?: string) =>
    post<S['GuardedResult']>(`/guarded/pending/${enc(pending)}/confirm`, confirmToken ? { confirmToken } : {}),
  // The window's seconds left and the node's own probe of each staged DNS socket (T27.14b).
  guardedPending: (pending: string) => get<S['GuardedPendingView']>(`/guarded/pending/${enc(pending)}`),
  // REQ: API-902, API-901 (T27.14g0) - another node's own web UI and API settings and listeners (admin).
  guardedNodeApi: (node: string) => get<S['GuardedNodeApi']>(`/guarded/nodes/${enc(node)}/api`),
  // REQ: API-904 (T27.14g) - the primary passes the admin's confirm of a `listen` change on another node on to it.
  guardedConfirmRelay: (pending: string, b: { confirmToken: string }) =>
    post<S['GuardedResult']>(`/guarded/pending/${enc(pending)}/confirm-relay`, b),
  guardedCancel: (pending: string) => post<S['GuardedResult']>(`/guarded/pending/${enc(pending)}/cancel`),
  // REQ: OPS-004 — "Check now" (admin).
  checkUpdates: () => post<S['UpdateStatus']>('/system/update-check'),
  // REQ: API-910 (T43.6, T43.7) — updates from the UI: the status (viewers), the plan (operators), and
  // the admin's operations, each carrying the proof made at the click (never kept by the UI).
  updates: () => get<S['UpdateOverview']>('/updates'),
  updatePlan: () => post<S['UpdatePlan']>('/updates/plan'),
  updateStart: (b: S['UpdateStartRequest']) => post<S['UpdateRolloutInfo']>('/updates/rollout', b),
  updateCancel: () => post<S['UpdateRolloutInfo']>('/updates/rollout/cancel'),
  updateRetry: (node: string, b: S['UpdateProofRequest']) =>
    post<S['UpdateRolloutInfo']>(`/updates/rollout/nodes/${enc(node)}/retry`, b),
  updateSkip: (node: string, b: S['UpdateProofRequest']) =>
    post<S['UpdateRolloutInfo']>(`/updates/rollout/nodes/${enc(node)}/skip`, b),
  // REQ: API-910 (design 8.1, D5) — an OIDC admin's fresh sign-in at the provider, and the code when the
  // provider gave no sign-in time. The design's routes; the server's side is T43.6 criterion 4 (ADR-1125 point 25).
  updateProofOidc: (b: UpdateOidcBegin) => post<{ authorizeUrl: string }>('/updates/proof/oidc', b),
  updateProofCode: (b: { proof: string; totp: string }) => post<S['UpdateRolloutInfo']>('/updates/proof/code', b),
  // `scope`: `cluster` (default, every node), `node:<id>`, or `site:<name>` (CLU-002).
  summary: (from = '-24h', to?: string, scope?: string) =>
    get<S['Summary']>('/stats/summary', { from, to, scope }),
  timeseries: (q: { from?: string; step?: S['Step']; scope?: string }) =>
    get<S['Items_TimeBucket']>('/stats/timeseries', q),
  // REQ: OBS-004 — `from` reads a window of hours instead of one (not with client or group).
  top: (kind: S['TopKind'], limit = 10, client?: string, group?: string, scope?: string, hour?: S['TopHour'], from?: string) =>
    get<S['Items_TopItem']>('/stats/top', { kind, limit, client, group, scope, hour, from }),
  latency: (by: S['LatencyBy'], scope?: string) => get<S['Items_LatencyRow']>('/stats/latency', { by, scope }),
  // REQ: OBS-016 — the service-level objectives and their error budgets.
  slo: (scope?: string) => get<S['SloStatus']>('/stats/slo', { scope }),
  // REQ: OBS-030 — answers per latency bucket over time, and recent exemplars.
  latencyHeatmap: (q: { from?: string; step?: string; by?: string; scope?: string }) =>
    get<S['LatencyHeatmap']>('/stats/latency/heatmap', q),
  latencyExemplars: (q: { from?: string; path?: string; scope?: string }) =>
    get<S['LatencyExemplars']>('/stats/latency/exemplars', q),
  // REQ: OBS-029 — queries per slot (network, a device, or a name).
  heatmap: (q: { from?: string; grain?: string; kind?: string; key?: string; measure?: string; scope?: string }) =>
    get<S['Heatmap']>('/stats/heatmap', q),
  // REQ: OBS-032 — where queries went (the network, or one device from the query log).
  flow: (q: { from?: string; client?: string; scope?: string }) => get<S['QueryFlow']>('/stats/flow', q),
  compare: (q: { from?: string; to?: string; step?: string }) => get<S['NodeCompare']>('/cluster/compare', q),
  // REQ: OBS-027 — who and what spent an objective's error budget.
  sloAttribution: (q: { objective?: string; from?: string; scope?: string; limit?: number; step?: string }) =>
    get<S['SloAttribution']>('/stats/slo/attribution', q),
  queries: (q: Query) => get<S['QueryPage']>('/queries', q),
  // REQ: FLT-005, OBS-903 (T58.3) — which of the newest logged names a pattern matches, before saving.
  matchPreview: (match: string, pattern: string) => get<S['MatchPreview']>('/queries/match-preview', { match, pattern }),
  // REQ: OBS-907 (T58.4) — what two or more devices had blocked, side by side (`client` repeats, once for each device).
  queriesCompare: (clients: string[], q: { from?: string; group?: string; scope?: string } = {}) => {
    const p = new URLSearchParams();
    for (const c of clients) p.append('client', c);
    for (const [k, v] of Object.entries(q)) if (v) p.set(k, v);
    return call<S['DeviceCompare']>('GET', `/queries/compare?${p}`);
  },
  explain: (q: { name: string; client?: string; qtype?: string }) => get<S['Explanation']>('/explain', q),
  // REQ: DNS-904 — how the built-in resolver walks to an answer (a real lookup).
  // REQ: DNS-906 — each node's root trust anchors and their RFC 5011 states.
  trustAnchors: () => get<S['Items_TrustAnchorStatus']>('/dnssec/anchors'),
  recursorTrace: (q: { name: string; qtype?: string; upstream?: string }) => get<S['RecursorTrace']>('/recursor/trace', q),
  lists: () => get<S['Items_ListInfo']>('/lists'),
  // REQ: FLT-004 — "update lists now" (202: what was queued; `refreshing` in `lists()` follows it).
  refreshLists: (names?: string[]) =>
    call<S['ListsRefreshResult']>('POST', '/lists/refresh', {
      body: names?.length ? { names } : {},
      headers: { 'idempotency-key': newKey() },
    }),
  // REQ: FLT-004 (T24.28, ADR-992) — which lists add little: the plan at a threshold (a read), and the apply
  // (a person's; the names are the ones previewed, so a plan that changed since is refused with 409).
  listPrunePlan: (thresholdPercent?: number) => get<S['ListPrunePlan']>('/lists/prune-plan', { thresholdPercent }),
  pruneLists: (b: S['ListsPruneRequest']) => post<S['ListsPruneResult']>('/lists/prune', b),
  groups: () => get<S['Items_GroupInfo']>('/groups'),
  // REQ: FLT-901, FLT-902 (T24.29) — the category catalog and what a selection costs, a group's content
  // and who it applies to, and the picker's networks and devices.
  categories: () => get<S['CategoriesView']>('/categories'),
  categoryBudget: (q: { group?: string; level?: string; categories?: string; tiers?: string; ads?: boolean }) =>
    get<S['BudgetView']>('/categories/budget', q),
  groupContent: (name: string) => get<S['GroupContentView']>(`/groups/${enc(name)}/content`),
  putGroupContent: (name: string, body: S['ContentInput'], opts: { dryRun?: boolean; confirm?: boolean } = {}) =>
    call<S['ConfigChange'] & { budget?: unknown; confirmationRequired?: boolean; heavyDailyDownloadBytes?: number }>(
      'PUT',
      `/groups/${enc(name)}/content`,
      { body, query: { dryRun: opts.dryRun || undefined, confirm: opts.confirm || undefined } },
    ),
  putGroupSources: (name: string, body: Record<string, unknown>, dryRun = false) =>
    call<S['ConfigChange']>('PUT', `/groups/${enc(name)}/sources`, { body, query: { dryRun: dryRun || undefined } }),
  profileDevices: () => get<S['ProfileDevices']>('/profiles/devices'),
  // REQ: OBS-901 (T26.3), the live network map; the filters narrow it on the server.
  map: (q: { network?: string; group?: string; device?: string; node?: string } = {}) => get<S['MapSnapshot']>('/map', q),
  // REQ: OBS-902 (T26.4, T26.5), the world view and the GeoIP database that places answers (ADR-959).
  mapWorld: (q: { node?: string } = {}) => get<S['MapWorld']>('/map/world', q),
  geoip: () => get<S['GeoipStatus']>('/map/geoip'),
  // REQ: OBS-902 (T26.10) - `edition` is `country` (the default), `city` or `network_owner`.
  geoipUpdate: (edition?: GeoipEdition) => call<S['GeoipStatus']>('POST', '/map/geoip/update', { body: {}, query: { edition } }),
  // REQ: OBS-902, API-901 (T26.9) - asks the source for the size and reports the space: nothing is written.
  geoipCheck: (edition?: GeoipEdition) => call<S['GeoipCheck']>('POST', '/map/geoip/check', { body: {}, query: { edition } }),
  geoipDelete: (edition?: GeoipEdition) => del<S['GeoipStatus']>('/map/geoip', { edition }),
  // REQ: OBS-902, NFR-001 (T26.11) - streamed upload of an .mmdb, .mmdb.gz or .tar.gz file with progress.
  geoipUpload: (edition: GeoipEdition, file: File, onProgress?: (loaded: number, total: number) => void): Promise<S['GeoipStatus']> =>
    new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('PUT', `/api/v1/map/geoip/file${qs({ edition })}`);
      xhr.withCredentials = true;
      xhr.setRequestHeader('accept', 'application/json');
      xhr.setRequestHeader('content-type', 'application/octet-stream');
      if (csrf) xhr.setRequestHeader('x-csrf-token', csrf);
      xhr.upload.onprogress = (ev) => {
        onProgress?.(ev.loaded, ev.lengthComputable ? ev.total : file.size);
      };
      xhr.onerror = () => reject(new ApiError({ status: 0, code: 'unavailable', detail: 'cannot reach the server' }));
      xhr.onabort = () => reject(new ApiError({ status: 0, code: 'unavailable', detail: 'upload cancelled' }));
      xhr.onload = () => {
        const text = xhr.responseText ?? '';
        let json: unknown;
        try {
          json = text ? JSON.parse(text) : undefined;
        } catch {
          json = undefined;
        }
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(json as S['GeoipStatus']);
          return;
        }
        const p = (json ?? {}) as Partial<Problem>;
        const wait = Number(xhr.getResponseHeader('retry-after'));
        const err = new ApiError({ ...p, status: xhr.status, detail: p.detail ?? (text || xhr.statusText), retryAfter: wait > 0 ? wait : undefined });
        if (xhr.status === 401 && err.code === 'unauthorized') onSignedOut?.();
        reject(err);
      };
      xhr.send(file);
    }),
  // `[map]` as a whole: the GeoIP card reads it and writes it back with its own `geoip` part (an admin's).
  geoipSettings: () => get<S['ConfigEntry']>('/map-settings/default'),
  putGeoipSettings: (body: Record<string, unknown>) => putCfg('/map-settings/default', body),
  // REQ: FLT-012 (T7.9) — the blockable services.
  services: () => get<S['Items_ServiceInfo']>('/services'),
  clients: () => get<S['Items_ClientInfo']>('/clients'),
  // REQ: OBS-038 — `muted` true also lists findings an anomaly mute matched (each has `mutedBy`).
  anomalies: (since = '-7d', acknowledged?: boolean, muted?: boolean) =>
    get<S['Items_AnomalyFinding']>('/analytics/anomalies', {
      since,
      acknowledged: acknowledged === undefined ? undefined : String(acknowledged),
      muted: muted === undefined ? undefined : String(muted),
    }),
  // REQ: OBS-014 — acknowledge findings (or take it back), on every node.
  acknowledgeAnomalies: (ids: string[], note?: string) =>
    post<S['AnomalyAckResult']>('/analytics/anomalies/acknowledge', { ids, ...(note ? { note } : {}) }),
  unacknowledgeAnomalies: (ids: string[]) => post<S['AnomalyAckResult']>('/analytics/anomalies/unacknowledge', { ids }),
  // REQ: OBS-015 — healthy, degraded, or severe, and why.
  health: () => get<S['Health']>('/system/health'),
  // REQ: OBS-033 — change markers (every node's, newest first), and notes.
  annotations: (q: { from?: string; to?: string; kinds?: string; scope?: string; limit?: number; before?: string }) =>
    get<S['AnnotationPage']>('/annotations', q),
  annotate: (b: S['NoteRequest']) => post<S['Annotation']>('/annotations', b),
  // REQ: OBS-020 — the synthetic probes of every node's listeners.
  probes: () => get<S['Items_ProbeResult']>('/system/probes'),
  // REQ: OBS-020 (T47.1, ADR-1161) — opt-in checks of the network's DNS servers.
  networkDns: () => get<S['Items_NetworkDnsCheck']>('/system/network-dns'),
  // REQ: OBS-009 (T7.14)
  newDomains: (since = '-24h', limit = 200) =>
    get<S['Items_NewDomain']>('/analytics/new-domains', { since, limit: String(limit) }),
  // REQ: AGT-012 (T8.6) — vqlog, from the Analyze page.
  vqlog: (q: string, dryRun = false) => get<S['VqlogResult']>('/analytics/vqlog', { q, dryRun: dryRun ? 'true' : undefined }),
  // REQ: T8.2, T8.3 — device names from the routers' DHCP and mDNS.
  dhcpLeases: () => get<S['Items_DhcpLease']>('/dhcp/leases'),
  // REQ: API-013 (T22.2, T24.15) - the networks the routers report, and the groups' networks.
  networks: () => get<S['Items_NetworkInfo']>('/networks'),
  // REQ: UPS-004 (T24.36) - the public resolvers the Upstreams page's simple view offers.
  upstreamPresets: () => get<S['UpstreamPresets']>('/upstream-presets'),
  // REQ: DNS-018 (T8.6)
  zones: () => get<S['Items_ZoneInfo']>('/zones'),
  // REQ: OBS-010 (T9.6)
  alertsStatus: () => get<S['AlertsStatus']>('/alerts'),
  alertTest: (name: string) => post<S['AlertTest']>(`/alerts/destinations/${enc(name)}/test`),
  // REQ: DSC-926 (T31.15) — admin-only action closing all open CMDB companion alerts.
  closeAllCompanionAlerts: () => post<S['CompanionAlertsClosed']>('/alerts/companion/close-all'),
  // REQ: API-002 (T9.12) — pre-save checks of a draft.
  checkUpstream: (body: Record<string, unknown>) => post<S['CheckResult']>('/checks/upstream', body),
  checkList: (body: Record<string, unknown>) => post<S['CheckResult']>('/checks/list', body),
  // REQ: OBS-025 (T13.3) — what each device looks like.
  identities: () => get<S['Items_DeviceIdentity']>('/clients/identities'),
  identity: (id: string) => get<S['DeviceIdentity']>(`/clients/${enc(id)}/identity`),
  rhythm: (id: string) => get<S['ClientRhythm']>(`/clients/${enc(id)}/rhythm`),
  // REQ: FLT-006, API-010 (T24.30, ADR-996) — a device's effective policy.
  clientPolicy: (id: string) => get<S['ClientPolicy']>(`/clients/${enc(id)}/policy`),
  timeline: (id: string, q: { from?: string; to?: string; bins?: number; lanes?: number } = {}) =>
    get<S['DeviceTimeline']>(`/clients/${enc(id)}/timeline`, q),
  // REQ: FLT-017 (T15.1) — Kubernetes workloads as devices.
  kubernetesStatus: () => get<S['KubernetesStatus']>('/kubernetes/status'),
  workloads: (q: { namespace?: string; group?: string; cursor?: string } = {}) =>
    get<S['WorkloadPage']>('/kubernetes/workloads', q),
  // The key keeps its slashes: `namespace/kind/name`.
  putWorkloadGroup: (key: string, group: string, dryRun = false) =>
    putCfg(`/kubernetes/map/${key.split('/').map(enc).join('/')}`, { group }, dryRun),
  // REQ: OBS-024 (T13.1) — what a whole shared configuration would have done.
  simulate: (body: S['SimulateRequest']) => post<S['Simulation']>('/simulate', body),
  cluster: () => get<S['ClusterView']>('/cluster'),
  promoteCluster: (emergency = false, password = '', totp = '') =>
    post<S['ClusterView']>('/cluster/promote', { emergency, password, ...(totp ? { totp } : {}) }),
  // REQ: CLU-001 (ADR-155) — remove a node from the cluster (admin); a node that is up needs `force`.
  removeNode: (id: string, o: { dryRun?: boolean; force?: boolean } = {}) =>
    del<S['NodeRemoval']>(`/cluster/nodes/${enc(id)}`, { dryRun: o.dryRun || undefined, force: o.force || undefined }),
  // REQ: OPS-010 — maintenance on a node (`local` or a node ID): not ready, still answering.
  startMaintenance: (node: string, body: S['MaintenanceRequest']) =>
    post<S['MaintenanceResult']>(`/nodes/${enc(node)}/maintenance`, body),
  endMaintenance: (node: string) => del<S['MaintenanceResult']>(`/nodes/${enc(node)}/maintenance`),
  // REQ: CLU-014 (T15.2) — failover drills (operators start and end them).
  startDrill: (node: string, body: S['DrillRequest'], dryRun = false) =>
    call<S['DrillStart']>('POST', `/nodes/${enc(node)}/drill`, { body, query: { dryRun: dryRun || undefined } }),
  endDrill: (node: string) => del<S['DrillStart']>(`/nodes/${enc(node)}/drill`),
  activeDrill: (node: string) => get<S['ActiveDrill']>(`/nodes/${enc(node)}/drill`),
  drills: (limit = 20) => get<S['DrillPage']>('/drills', { limit }),
  drillReport: (id: string) => get<S['DrillReport']>(`/drills/${enc(id)}`),
  affinity: (window = '7d') => get<S['AffinityPage']>('/clients/affinity', { window }),
  // REQ: CLU-013 (T13.2) — staged rollouts and pins (commands need an admin).
  rolloutStatus: () => get<S['RolloutStatus']>('/cluster/rollout'),
  clusterVersions: () => get<S['ClusterVersions']>('/cluster/versions'),
  promoteRollout: () => post<S['RolloutAction']>('/cluster/rollout/promote'),
  abortRollout: () => post<S['RolloutAction']>('/cluster/rollout/abort'),
  pinVersion: (version: string, reason: string, dryRun = false) =>
    call<S['RolloutAction']>('POST', `/cluster/versions/${enc(version)}/pin`, { body: { reason }, query: { dryRun: dryRun || undefined } }),
  unpin: (dryRun = false) => del<S['RolloutAction']>('/cluster/pin', { dryRun: dryRun || undefined }),
  localNames: () => get<S['Items_LocalName']>('/records'),
  forwards: () => get<S['Items_ForwardInfo']>('/forwards'),
  rules: () => get<S['Items_RuleInfo']>('/rules'),
  /** REQ: API-901 (T58.2) — the rules with the configuration version they were read at (the ETag), for `If-Match`. */
  rulesVersioned: async () => {
    let etag: string | undefined;
    const r = await call<S['Items_RuleInfo']>('GET', '/rules', { onHeaders: (h) => (etag = h.get('etag') ?? undefined) });
    return { items: r.items, etag };
  },
  cacheStats: () => get<S['Items_CacheNodeStats']>('/cache/stats'),
  cacheLookup: (name: string) => get<S['CacheLookup']>('/cache/lookup', { name }),
  cacheEntries: (q: { sort?: string; limit?: number; node?: string }) =>
    get<S['Items_CacheNodeEntries']>('/cache/entries', q),
  cacheFlush: (body: S['CacheFlushRequest']) => post<S['CacheFlushResult']>('/cache/flush', body),
  blocking: () => get<S['Items_BlockingNode']>('/blocking'),
  blockingPause: (body: S['BlockingRequest']) => post<S['Items_BlockingNode']>('/blocking/pause', body),
  blockingResume: (body: S['BlockingRequest']) => post<S['Items_BlockingNode']>('/blocking/resume', body),
  upstreams: () => get<S['Items_UpstreamInfo']>('/upstreams'),
  // REQ: OBS-018 — what shadow lists would have blocked, and likely over-blocking.
  shadowLists: () => get<S['Items_ShadowListStats']>('/analytics/shadow-lists'),
  overblocking: (limit = 50) => get<S['Items_OverblockSuspect']>('/analytics/overblocking', { limit }),
  // REQ: OBS-019 — upstream answer quality and second opinions, per node.
  upstreamChecks: () => get<S['Items_UpstreamChecks']>('/analytics/upstream-checks'),

  // Configuration changes (API-002, API-010). Each change carries a fresh Idempotency-Key, so a
  // retried request (flaky Wi-Fi) is applied once.
  // REQ: DSC-919 (review of T31.10a) — `ifMatch` is the configuration version the device was read
  // at (`client`'s ETag): a change made since is refused (412) instead of being undone.
  putClient: (name: string, body: S['ClientInput'], dryRun = false, simulate?: string, ifMatch?: string) =>
    putCfg<S['ClientChange']>(`/clients/${enc(name)}`, body, dryRun, simulate, ifMatch ? { 'if-match': ifMatch } : undefined),
  /** One device as it is now, with the configuration version it was read at (its ETag, quoted). */
  client: async (id: string): Promise<{ device: S['ClientInfo']; etag: string | null }> => {
    let etag: string | null = null;
    const device = await call<S['ClientInfo']>('GET', `/clients/${enc(id)}`, { onHeaders: (h) => (etag = h.get('etag')) });
    return { device, etag };
  },
  putRecords: (name: string, body: S['RecordsInput'], dryRun = false, simulate?: string) =>
    putCfg(`/records/${enc(name)}`, body, dryRun, simulate),
  deleteRecords: (name: string) => delCfg(`/records/${enc(name)}`),
  putForward: (domain: string, body: S['ForwardInput'], dryRun = false, simulate?: string) =>
    putCfg(`/forwards/${enc(domain)}`, body, dryRun, simulate),
  deleteForward: (domain: string) => delCfg(`/forwards/${enc(domain)}`),
  // REQ: DNS-010 (T27.7) — an authoritative zone made in the UI or API.
  putZone: (name: string, body: S['ZoneInput'], dryRun = false, simulate?: string) =>
    putCfg(`/zones/${enc(name)}`, body, dryRun, simulate),
  deleteZone: (name: string) => delCfg(`/zones/${enc(name)}`),
  // REQ: FLT-005 (T6.12) — quick rules.
  putRule: (id: string, body: S['RuleInput'], dryRun = false, simulate?: string, ifMatch?: string) =>
    putCfg(`/rules/${enc(id)}`, body, dryRun, simulate, ifMatch ? { 'if-match': ifMatch } : undefined),
  // REQ: API-015 (T23.6, ADR-903 §4) — stored secrets: metadata and the node's store only. A value
  // goes in once (PUT) and is never read back; the answers carry none.
  secrets: () => get<S['SecretsStatus']>('/secrets'),
  // REQ: API-015 (ADR-903 §2) — `ifMatch` is the secrets head's etag as the page last read it:
  // a write after another admin's change is refused (412) rather than overwriting it.
  putSecret: (name: string, value: string, kind = 'text', dryRun = false, ifMatch?: string) =>
    putCfg<S['SecretChange']>(`/secrets/${enc(name)}`, { value, kind }, dryRun, undefined, ifMatch ? { 'if-match': `"${ifMatch}"` } : undefined),
  deleteSecret: (name: string, force = false, ifMatch?: string) =>
    delCfg<S['SecretChange']>(`/secrets/${enc(name)}`, false, { force: force || undefined }, ifMatch ? { 'if-match': `"${ifMatch}"` } : undefined),
  // REQ: AGT-904 (T59.2, ADR-1149) — the assistant's settings (admins write, operators read; signed-in
  // sessions only), its price table and usage. The key is the secret `assistant.anthropic_key`.
  assistantSettings: () => get<S['AssistantSettingsView']>('/assistant/settings'),
  putAssistantSettings: (b: Record<string, unknown>, dryRun = false) => putCfg('/assistant/settings', b, dryRun),
  assistantUsage: () => get<S['AssistantStatus']>('/assistant/usage'),
  // REQ: AGT-901, AGT-903, API-913 (T59.3) — session-only assistant conversations and "What was sent".
  assistantConversations: (all = false, limit?: number) => {
    const q: Record<string, string | number | boolean> = {};
    if (all) q.all = true;
    if (limit !== undefined) q.limit = limit;
    return get<S['AssistantConversationList']>('/assistant/conversations', Object.keys(q).length ? q : undefined);
  },
  createAssistantConversation: (b: S['CreateConversationRequest']) =>
    post<S['AssistantConversationSummary']>('/assistant/conversations', b),
  assistantConversation: (id: string) =>
    get<S['AssistantConversationDetail']>(`/assistant/conversations/${enc(id)}`),
  deleteAssistantConversation: (id: string) =>
    del(`/assistant/conversations/${enc(id)}`),
  assistantSent: (id: string) =>
    get<S['AssistantSentView']>(`/assistant/conversations/${enc(id)}/sent`),
  // REQ: AGT-902, API-913 (T59.4) — session-only assistant proposal approve, reject, and Undo.
  approveAssistantProposal: (id: string, b: S['ApproveProposalRequest']) =>
    post<S['AssistantProposalDecision']>(`/assistant/proposals/${enc(id)}/approve`, b),
  rejectAssistantProposal: (id: string, b: S['RejectProposalRequest'] = {}) =>
    post<S['AssistantProposalDecision']>(`/assistant/proposals/${enc(id)}/reject`, b),
  undoAssistantProposal: (u: S['AssistantUndoInfo']) => {
    if (!u.path.startsWith('/api/v1/')) throw new Error('Invalid undo path');
    const p = u.path.slice('/api/v1'.length);
    if (u.method === 'DELETE') return call<unknown>('DELETE', p);
    if (u.method === 'PUT') return call<unknown>('PUT', p, { body: u.beforeBody });
    throw new Error('Unsupported undo method');
  },
  // REQ: API-002 (T7.5, ADR-069) — upstreams, upstream groups, lists, and groups.
  configEntries: (kind?: string) => get<S['Items_ConfigEntry']>('/config/entries', { kind }),
  /** REQ: API-901 (T58.2) — the entries with the configuration version they were read at (the ETag), for `If-Match`. */
  configEntriesVersioned: async (kind: string) => {
    let etag: string | undefined;
    const r = await call<S['Items_ConfigEntry']>('GET', '/config/entries', { query: { kind }, onHeaders: (h) => (etag = h.get('etag') ?? undefined) });
    return { items: r.items, etag };
  },
  // REQ: DSC-014 (T25.3) — the network inventory's status and its discovery workers.
  discoveryStatus: () => get<S['DiscoveryStatus']>('/discovery/status'),
  discoveryHealth: () => get<S['DiscoveryHealthResponse']>('/discovery/health'),
  // REQ: DSC-906, DSC-902, DSC-903 (T31.2) — the CMDB: its status, a page of CIs, one CI with its records
  // side by side, the merge proposals, and the manual link, unlink, merge and split (each with a dry
  // run that previews the records that would move).
  cmdbStatus: () => get<S['CmdbStatus']>('/cmdb/status'),
  // REQ: DSC-918 (T31.9b) — the observation feed's status (operators; the companion pulls the rest).
  observationsStatus: () => get<S['ObservationStatus']>('/observations/status'),
  cmdbCis: (q: { type?: string; q?: string; after?: string; limit?: number } = {}) => get<S['CmdbCiPage']>('/cmdb/cis', q),
  cmdbCi: (id: string) => get<S['CmdbCiDetail']>(`/cmdb/cis/${enc(id)}`),
  cmdbProposals: () => get<S['CmdbProposal'][]>('/cmdb/proposals'),
  cmdbChange: (op: 'link' | 'unlink' | 'merge' | 'split', id: string, body: Record<string, unknown>, dryRun: boolean, reason?: string) =>
    call<S['CmdbChange']>('POST', `/cmdb/cis/${enc(id)}/${op}`, {
      body,
      query: { dryRun: dryRun || undefined },
      headers: idem(dryRun, reason ? { 'x-wrendns-reason': reason } : undefined),
    }),
  // REQ: DSC-004 (T25.6, ADR-1002) — Test one configured SNMP agent (by name, never an address). A dry
  // run lists the OIDs and sends nothing; a test waits 60 s after the last one.
  snmpTest: (agent: string, dryRun: boolean) =>
    call<S['SnmpTestResult']>('POST', '/discovery/snmp/test', {
      body: { agent },
      query: { dryRun: dryRun || undefined },
      headers: idem(dryRun),
    }),
  // REQ: CLD-904 (T36.10b) — the DNS providers (the credential as a stored secret's name), and an admin's
  // create, replace and delete.
  dnsProviders: () => get<S['DnsProviderList']>('/dns-providers'),
  putDnsProvider: (name: string, b: Record<string, unknown>) => putCfg(`/dns-providers/${enc(name)}`, b),
  deleteDnsProvider: (name: string) => delCfg(`/dns-providers/${enc(name)}`),
  // REQ: CLD-904, CLD-919 (T36.10b step b3) — Test a provider (the scope its credential has; the first success
  // ends dry run), read its record sets with who owns each, and adopt one (admins; never an agent).
  testDnsProvider: (name: string) => call<S['DnsProviderTestResult']>('POST', `/dns-providers/${enc(name)}/test`),
  // REQ: CLD-904 (T36.10b step b5) — verify a delegated provider's CNAME at the zone's authoritative servers.
  verifyDnsProvider: (name: string) => call<S['DnsProviderVerifyResult']>('POST', `/dns-providers/${enc(name)}/verify`),
  dnsProviderRecords: (name: string) => get<S['DnsProviderRecords']>(`/dns-providers/${enc(name)}/records`),
  adoptDnsRecord: (name: string, record: { name: string; recordType: string }) =>
    post<S['DnsProviderAdopted']>(`/dns-providers/${enc(name)}/records/adopt`, record),
  // REQ: CLD-919 (release) - the inverse of adopt: the node no longer manages the record set; nothing is sent.
  releaseDnsRecord: (name: string, record: { name: string; recordType: string }) =>
    post<S['DnsProviderReleased']>(`/dns-providers/${enc(name)}/records/release`, record),
  // REQ: DSC-915 (T36.10e) — dynamic DNS: each location's public address record, an admin's entry, and the
  // admin's two actions (publish now, remove the record), each with a dry run.
  dynamicDns: () => get<S['DynamicDnsList']>('/dynamic-dns'),
  putDynamicDns: (location: string, b: Record<string, unknown>, dryRun = false) => putCfg(`/dynamic-dns/${enc(location)}`, b, dryRun),
  deleteDynamicDns: (location: string) => delCfg(`/dynamic-dns/${enc(location)}`),
  dynamicDnsAct: (location: string, op: 'update' | 'withdraw', dryRun: boolean) =>
    call<S['DynamicDnsResult']>('POST', `/dynamic-dns/${enc(location)}/${op}`, { query: { dryRun: dryRun || undefined } }),
  // REQ: CLD-903 (T36.10d) — the certificates the cluster gets for its own names; a renewal takes minutes, so its answer
  // only says that it started.
  certificates: () => get<S['CertificateList']>('/certificates'),
  putCertificate: (name: string, b: Record<string, unknown>, dryRun = false) => putCfg(`/certificates/${enc(name)}`, b, dryRun),
  deleteCertificate: (name: string) => delCfg(`/certificates/${enc(name)}`),
  renewCertificate: (name: string, dryRun: boolean) =>
    call<S['CertificateRenewal']>('POST', `/certificates/${enc(name)}/renew`, { query: { dryRun: dryRun || undefined } }),
  clearCertificateCount: (name: string) => call<S['CertificateCountCleared']>('POST', `/certificates/${enc(name)}/clear-count`),
  // REQ: DSC-917 (T36.10f) — the local names an admin chose to publish, the same way.
  publicNames: () => get<S['PublicNameList']>('/public-names'),
  putPublicName: (name: string, b: Record<string, unknown>, dryRun = false) => putCfg(`/public-names/${enc(name)}`, b, dryRun),
  deletePublicName: (name: string) => delCfg(`/public-names/${enc(name)}`),
  publicNameAct: (name: string, op: 'update' | 'withdraw', dryRun: boolean) =>
    call<S['DynamicDnsResult']>('POST', `/public-names/${enc(name)}/${op}`, { query: { dryRun: dryRun || undefined } }),
  // REQ: DSC-914 (T36.10c) — the locations with the names each composes, and a location's create, replace and
  // delete (the writes with a dry run; a reason goes in the audit record).
  locations: () => get<S['LocationList']>('/locations'),
  putLocation: (slug: string, body: S['LocationInput'], dryRun = false, reason?: string) =>
    putCfg(`/locations/${enc(slug)}`, body, dryRun, undefined, reason ? { 'x-wrendns-reason': reason } : undefined),
  deleteLocation: (slug: string, reason?: string) =>
    delCfg(`/locations/${enc(slug)}`, false, undefined, reason ? { 'x-wrendns-reason': reason } : undefined),
  // REQ: OPS-008, DSC-919 (T51.3 stage 1, ADR-1132) — DHCP pools and reservations: stored and validated
  // only in this stage (admin writes, dry-run preview).
  dhcpPools: () => get<S['DhcpPoolList']>('/dhcp/pools'),
  dhcpStatus: () => get<S['DhcpStatusResponse']>('/dhcp/status'),
  dhcpObservations: () => get<S['DhcpObservationsResponse']>('/dhcp/observations'),
  dhcpCluster: () => get<S['DhcpClusterResponse']>('/dhcp/cluster'),
  putDhcpPool: (name: string, body: S['DhcpPoolBody'], dryRun = false) => putCfg(`/dhcp/pools/${enc(name)}`, body, dryRun),
  deleteDhcpPool: (name: string, dryRun = false) => delCfg(`/dhcp/pools/${enc(name)}`, dryRun),
  dhcpReservations: () => get<S['DhcpReservationList']>('/dhcp/reservations'),
  putDhcpReservation: (mac: string, body: S['DhcpReservationBody'], dryRun = false) => putCfg(`/dhcp/reservations/${enc(mac)}`, body, dryRun),
  deleteDhcpReservation: (mac: string, dryRun = false) => delCfg(`/dhcp/reservations/${enc(mac)}`, dryRun),
  // REQ: OPS-905, OPS-008, ADR-907 (T51.3 stage 3) — admin Check now probe and lease release (RESET).
  dhcpCheckNow: () => post<S['DhcpCheckResponse']>('/dhcp/check'),
  dhcpV6CheckNow: () => post<S['DhcpV6CheckResponse']>('/dhcp/v6/check'),
  dhcpReleaseLease: (mac: string) => post<S['DhcpReleaseResponse']>(`/dhcp/leases/${enc(mac)}/release`),
  // REQ: CLD-901, CLD-902 (T36.5; spec/14 §4.4, §4.5, §9, §12.2, §13) — WrenDNS Cloud status and guarded LAN-only admin actions.
  cloudStatus: () => get<S['CloudStatus']>('/cloud/status'),
  cloudLinkStart: (b: S['CloudLinkStartRequest'] = {}) => post<S['CloudLinkStartResponse']>('/cloud/link/start', b),
  cloudLinkPoll: (attemptId: string) => get<S['CloudLinkPollResponse']>(`/cloud/link/poll/${enc(attemptId)}`),
  cloudCtWatch: () => get<S['CloudCtWatch']>('/cloud/ct-watch'),
  cloudCtAck: (ids: string[]) => post<S['CloudCtWatch']>('/cloud/ct-watch/ack', { ids }),
  cloudHostedDevices: () => get<S['CloudHostedDevices']>('/cloud/hosted-devices'),
  cloudUnlink: (b: S['CloudActionRequest'] = {}) => post<S['CloudUnlinkResponse']>('/cloud/unlink', b),
  cloudNewKey: (b: S['CloudActionRequest'] = {}) => post<S['CloudNewKeyResponse']>('/cloud/key/new', b),
  cloudMoveSlug: (b: S['CloudMoveSlugRequestBody']) => post<S['CloudMoveSlugResponse']>('/cloud/move-slug', b),
  cloudRetry: (b: S['CloudActionRequest'] = {}) => post<S['CloudRetryResponse']>('/cloud/retry', b),
  cloudUpdateSettings: (b: S['CloudSettingsRequest']) => call<S['CloudSettingsResponse']>('PUT', '/cloud/settings', { body: b }),
  // REQ: CLD-922 (T36.16b; spec/14 §6.4) — the policy sync: its status, the exact preview (changes nothing) and the change.
  cloudSync: () => get<S['CloudSyncStatus']>('/cloud/sync'),
  cloudSyncPreview: (b: S['CloudSyncPreviewRequest']) => post<S['CloudSyncPreview']>('/cloud/sync/preview', b),
  cloudSyncSend: (b: S['CloudSyncSendRequest']) => post<S['CloudSyncStatus']>('/cloud/sync/send', b),
  cloudSyncUpdate: (b: S['CloudSyncRequest']) => call<S['CloudSyncStatus']>('PUT', '/cloud/sync', { body: b }),
  // REQ: API-004, API-016, CLD-902 (T36.6) — hosted sign-in approvals, node factors, settings, and relayed verification.
  hostedVerify: (b: S['HostedVerifyRequest']) => post<S['HostedVerifyResponse']>('/auth/hosted/verify', b),
  hostedTotpSetup: (sub?: string) => post<S['TotpSetup']>(sub ? hs(sub, '/totp/setup') : '/auth/hosted/totp/setup'),
  hostedTotpEnable: (code: string, sub?: string) => post<void>(sub ? hs(sub, '/totp/enable') : '/auth/hosted/totp/enable', { code }),
  hostedTotpDisable: (sub: string) => del<void>(hs(sub, '/totp')),
  hostedPasskeyBegin: (sub?: string) => post<S['PasskeyRegisterBeginResponse']>(sub ? hs(sub, '/passkeys/begin') : '/auth/hosted/passkeys/begin'),
  hostedPasskeyFinish: (b: S['PasskeyRegisterFinishRequest'], sub?: string) =>
    post<S['HostedPasskeyInfo']>(sub ? hs(sub, '/passkeys/finish') : '/auth/hosted/passkeys/finish', b),
  hostedPasskeyDelete: (sub: string, id: string) => del<void>(hs(sub, `/passkeys/${enc(id)}`)),
  hostedAuth: () => get<S['HostedAuthState']>('/cloud/hosted'),
  hostedApprovePending: (sub: string, role: string) => post<S['HostedSubjectInfo']>(`/cloud/hosted/pending/${enc(sub)}/approve`, { role }),
  hostedRejectPending: (sub: string) => del<void>(`/cloud/hosted/pending/${enc(sub)}`),
  hostedUpsertSubject: (sub: string, b: S['UpsertHostedSubjectRequest']) => call<S['HostedSubjectInfo']>('PUT', hs(sub), { body: b }),
  hostedDeleteSubject: (sub: string) => del<void>(hs(sub)),
  hostedUpdateSettings: (b: S['HostedSettingsUpdateRequest']) => call<S['HostedAuthState']>('PUT', '/cloud/hosted/settings', { body: b }),
  hostedAckCtAlert: (note?: string) => post<S['HostedAuthState']>('/cloud/hosted/ct-alert/ack', note ? { note } : {}),
  // REQ: API-906 (T31.20, T31.21, ADR-1121) — companion pages registry, pairing bundles, key rotation, and tickets.
  companions: () => get<S['CompanionsList']>('/companions'),
  // REQ: API-917 (ADR-1237) — the DNS names that companions set. `keep`: the page's password on a replica.
  nameGrants: () => get<S['NameGrantList']>('/name-grants'),
  nameWindow: (body: Partial<S['NameGrantOpen']>, keep: PasswordKept) => call<S['NameGrantWindow']>('POST', '/name-grants/window', { body, keep }),
  closeNameWindow: () => del<S['NameGrantWindow']>('/name-grants/window'),
  clearNameRequests: () => post<S['NameGrantWindow']>('/name-grants/window/clear'),
  matchNameCode: (body: S['NameGrantMatch'], keep: PasswordKept) => call<S['NameGrantPreview']>('POST', '/name-grants/match', { body, keep }),
  approveNames: (body: S['NameGrantApprove'], keep: PasswordKept) => call<S['NameGrantInfo']>('POST', '/name-grants/approve', { body, keep }),
  refuseNames: (requestId: string) => post<S['NameGrantWindow']>('/name-grants/refuse', { requestId }),
  patchNames: (id: string, body: Partial<S['NameGrantPatch']>, keep: PasswordKept) => call<S['NameGrantInfo']>('PATCH', `/name-grants/${enc(id)}`, { body, keep }),
  decideNameAddress: (id: string, body: S['NameGrantAddress'], keep: PasswordKept) =>
    call<S['NameGrantInfo']>('POST', `/name-grants/${enc(id)}/address`, { body, keep }),
  confirmNames: (ids: string[], keep: PasswordKept) => call<S['NameGrantInfo'][]>('POST', '/name-grants/confirm', { body: { ids }, keep }),
  removeNames: (id: string) => del<void>(`/name-grants/${enc(id)}`),
  // REQ: API-918 - a companion's certificate: the administrator's actions, and the revocation by name (also for a removed one).
  certificateAction: (id: string, body: S['NameGrantCertificateAction'], keep: PasswordKept) =>
    call<S['NameGrantInfo']>('POST', `/name-grants/${enc(id)}/certificate`, { body, keep }),
  revokeCompanionCertificate: (name: string, keep: PasswordKept) =>
    call<S['CertificateRevocation']>('POST', '/certificates/_companions/revoke', { body: { name }, keep }),
  companionOrigins: () => get<S['CompanionOriginsStatus']>('/companions/origins'),
  discoverCompanion: (body: S['CompanionDiscoverRequest']) => post<S['CompanionDiscovery']>('/companions/discover', body),
  // REQ: API-906 (ADR-1253) - `listVersion`: the `version` of the list that the change was made from.
  patchCompanion: (id: string, body: S['CompanionPatch'], listVersion?: string | null) =>
    call<S['CompanionEntry']>('PATCH', `/companions/${enc(id)}`, { body, query: { listVersion: listVersion || undefined } }),
  deleteCompanion: (id: string, keepRecord = false, listVersion?: string | null) =>
    call<void>('DELETE', `/companions/${enc(id)}`, { query: { keepRecord: keepRecord || undefined, listVersion: listVersion || undefined } }),
  // REQ: API-912 (T55.2, ADR-1139) — admin routes for viewing/removing companion block entries.
  companionNodeFacts: (id: string) => get<S['CompanionNodeFacts']>(`/companions/${enc(id)}/node-facts`),
  companionEdgeFacts: (id: string) => get<S['CompanionEdgeFacts']>(`/companions/${enc(id)}/edge-facts`),
  routerPortForwards: (name: string) => get<S['EdgeRouter']>(`/routers/${enc(name)}/port-forwards`),
  companionBlocks: (id: string) => get<S['CompanionBlocksList']>(`/companions/${enc(id)}/blocks`),
  deleteCompanionBlock: (id: string, entry: string) => del<void>(`/companions/${enc(id)}/blocks/${enc(entry)}`),
  deleteAllCompanionBlocks: (id: string) => del<S['CompanionBlocksRemoved']>(`/companions/${enc(id)}/blocks`),
  issueCompanionToken: (id: string) => post<S['CompanionPairingBundle']>(`/companions/${enc(id)}/token`),
  rotateCompanionKeys: () => post<S['CompanionKeys']>('/companions/keys/rotate'),
  issueCompanionTicket: (id: string, body: S['CompanionTicketRequest']) =>
    post<S['CompanionTicketAnswer']>(`/companions/${enc(id)}/ticket`, body),
  issueCompanionPass: (id: string, theme: 'light' | 'dark') =>
    post<S['CompanionPassAnswer']>(`/companions/${enc(id)}/pass`, { theme }),
  deleteCompanionPass: (id: string) =>
    fetch(`/api/v1/companions/${enc(id)}/pass`, { method: 'DELETE', credentials: 'same-origin', keepalive: true, headers: csrf ? { 'X-CSRF-Token': csrf } : {} }).catch(() => {}),
  stepUpCompanionPass: (id: string, body: S['CompanionPassStepUpRequest']) =>
    post<S['CompanionPassStepUpAnswer']>(`/companions/${enc(id)}/pass/step-up`, body),
  putEntry: (path: EntryPath, name: string, body: Record<string, unknown>, dryRun = false, simulate?: string, ifMatch?: string) =>
    putCfg(`/${path}/${enc(name)}`, body, dryRun, simulate, ifMatch ? { 'if-match': ifMatch } : undefined),
  deleteEntry: (path: EntryPath, name: string, dryRun = false, ifMatch?: string) =>
    delCfg(`/${path}/${enc(name)}`, dryRun, undefined, ifMatch ? { 'if-match': ifMatch } : undefined),
  deleteRule: (id: string, ifMatch?: string) => delCfg(`/rules/${enc(id)}`, false, undefined, ifMatch ? { 'if-match': ifMatch } : undefined),
  deleteClient: (name: string) => delCfg<S['ClientChange']>(`/clients/${enc(name)}`),
  // REQ: CLD-923 (T36.8a) — a device's keys; a value is only in the answer of the call that made it.
  deviceKeys: (id: string) => call<S['DeviceKeys']>('GET', `/clients/${enc(id)}/keys`),
  createDeviceKey: (id: string, transport: S['DeviceKeyTransport']) =>
    call<S['DeviceKeyChange']>('POST', `/clients/${enc(id)}/keys`, { body: { transport } }),
  rotateDeviceKey: (id: string, keyId: string, graceSecs: number) =>
    call<S['DeviceKeyChange']>('POST', `/clients/${enc(id)}/keys/${enc(keyId)}/rotate`, { body: { graceSecs } }),
  revokeDeviceKey: (id: string, keyId: string) => call<S['DeviceKeyChange']>('DELETE', `/clients/${enc(id)}/keys/${enc(keyId)}`),
  // REQ: API-909 (T42.4) — a device's links; the link string is only in the answer of the call that made it.
  deviceLinks: (id: string) => call<S['DeviceLinks']>('GET', `/clients/${enc(id)}/links`),
  createDeviceLink: (id: string, body: S['DeviceLinkInput']) => post<S['NewDeviceLink']>(`/clients/${enc(id)}/links`, body),
  patchDeviceAnswers: (id: string, body: S['DeviceAnswersInput']) => call<void>('PATCH', `/clients/${enc(id)}/links`, { body }),
  patchDeviceLink: (id: string, link: string, body: S['DeviceLinkPatch']) =>
    call<S['DeviceLinkInfo']>('PATCH', `/clients/${enc(id)}/links/${enc(link)}`, { body }),
  confirmDeviceLink: (id: string, link: string, fingerprint: string) =>
    post<S['DeviceLinkInfo']>(`/clients/${enc(id)}/links/${enc(link)}/confirm`, { fingerprint }),
  removeDeviceLink: (id: string, link: string) => post<S['DeviceLinkInfo']>(`/clients/${enc(id)}/links/${enc(link)}/remove`),
  revokeDeviceLink: (id: string, link: string) => call<S['DeviceLinkInfo']>('DELETE', `/clients/${enc(id)}/links/${enc(link)}`),
  deviceLinkReport: (id: string, link: string) => call<S['DeviceLinkReport']>('GET', `/clients/${enc(id)}/links/${enc(link)}/report`),
  clearDeviceLinkInstalls: (id: string, link: string) => post<S['DeviceLinkInfo']>(`/clients/${enc(id)}/links/${enc(link)}/clear-installs`),
  // REQ: API-908 (T42.5) — the keys of this node's API certificate.
  apiKey: () => get<S['ApiKey']>('/api-key'),
  makeNextApiKey: () => post<S['ApiKey']>('/api-key/next'),
  cancelNextApiKey: () => del<S['ApiKey']>('/api-key/next'),
  announceApiKeys: (keys: string[]) => call<S['ApiKey']>('PUT', '/api-key/announced', { body: { keys } }),
  dismissApiKeyWarning: () => del<S['ApiKey']>('/api-key/unannounced'),
  settleDeviceLink: (id: string, link: string, body: S['DeviceLinkConflictInput']) =>
    post<void>(`/clients/${enc(id)}/links/${enc(link)}/conflict`, body),
};
