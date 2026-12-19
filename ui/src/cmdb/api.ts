// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: DSC-918 (T31.11c) - the companion's pages call only their own server: the API under
// /api/v1/ (problems are `{status, code, detail, hint}`) and the sign-in endpoints under the
// contract prefix (refusals are `{error, code}`). Cookies are the companion's own (same origin).

export const WELL_KNOWN = '/.well-known/wrendns-companion/v1';

export class ApiError extends Error {
  status: number;
  code: string;
  hint: string;
  constructor(status: number, code: string, message: string, hint = '') {
    super(message);
    this.status = status;
    this.code = code;
    this.hint = hint;
  }
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  let r: Response;
  try {
    r = await fetch(path, { credentials: 'same-origin', cache: 'no-store', ...init });
  } catch {
    throw new ApiError(0, 'unreachable', 'The CMDB companion does not answer.');
  }
  const text = await r.text();
  let body: Record<string, unknown> = {};
  try {
    body = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    body = {};
  }
  if (!r.ok) {
    const msg = String(body.detail ?? body.error ?? `HTTP ${r.status}`);
    throw new ApiError(r.status, String(body.code ?? ''), msg, String(body.hint ?? ''));
  }
  return body as T;
}

export function getJson<T>(path: string): Promise<T> {
  return call<T>(path);
}

export function postJson<T>(path: string, body: unknown): Promise<T> {
  return call<T>(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

export type Role = 'viewer' | 'operator' | 'admin';
export type TokenState = 'none' | 'set' | 'missing' | 'unreadable';

export interface Settings {
  listen: string;
  data_dir: string;
  node_url: string | null;
  peer: string;
  node_ca: boolean;
  node_token: TokenState;
  node_token_file: string | null;
  node_token_problem: string | null;
  node_token_file_open: boolean;
  pull: boolean;
  /** Which credential the pull uses (never the token). */
  pull_credential: 'paired' | 'token_file' | 'none';
  /** Why a paired companion does not pull. */
  pull_problem: string | null;
  paired: boolean;
  max_disk_mib: number;
  skip_node_import: boolean;
  tls_cert: string | null;
  tls_key: string | null;
  https: HttpsMode;
  trusted_proxies: string[];
}

/** REQ: DSC-918 (T31.24) - how requests reach the companion. */
export type HttpsMode = 'tls' | 'behind_tls_proxy' | 'none';

export interface HttpsState {
  mode: HttpsMode;
  /** The sign-in endpoints answer (over HTTPS) at all. */
  signin: boolean;
  hsts: boolean;
  signin_off_reason?: string;
  certificate: { not_after: string; days_left: number; expiring_soon: boolean; expired: boolean } | null;
}

export interface Status {
  source_records: number;
  cis: number;
  crosswalk_rows: number;
  aliases: number;
  window_rows: number;
  runs: number;
  bodies: number;
  unlinked_records: number;
  outbound_capped: number;
  used_bytes: number;
  max_disk_mib: number;
  pull: {
    cursor: string | null;
    epoch: string | null;
    last_ms: number | null;
    last_ok_ms: number | null;
    error: string | null;
    snapshots: number;
  };
  node_import: {
    last_ms: number | null;
    skipped_ms: number | null;
    waiting: { state: string; error: string | null; reason: string } | null;
  };
  settings: Settings;
  ui: boolean;
  dev_signin: boolean;
  signin: { paired: boolean; issuer?: string; members?: string[]; pairing_needed?: boolean };
  https: HttpsState;
  you: { role: Role; name: string; source: string };
}

/** A time in Unix milliseconds, or a dash. */
export function when(ms: number | null | undefined): string {
  return ms ? new Date(ms).toLocaleString() : '-';
}

/** Bytes as KiB, MiB or GiB. */
export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MiB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GiB`;
}
