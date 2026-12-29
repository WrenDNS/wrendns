// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: DSC-918, DSC-920, DSC-921 (T31.11c, T31.12) - the companion's pages call only their own
// server: the API under /api/v1/ (problems are `{status, code, detail, hint}`) and the sign-in
// endpoints under the contract prefix (refusals are `{error, code}`). Cookies are the companion's
// own (same origin).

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

export function postJson<T>(path: string, body: unknown, idempotencyKey?: string): Promise<T> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (idempotencyKey) headers['Idempotency-Key'] = idempotencyKey;
  return call<T>(path, { method: 'POST', headers, body: JSON.stringify(body) });
}

export function putJson<T>(path: string, body: unknown, idempotencyKey?: string): Promise<T> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (idempotencyKey) headers['Idempotency-Key'] = idempotencyKey;
  return call<T>(path, {
    method: 'PUT',
    headers,
    body: JSON.stringify(body),
  });
}

export function deleteJson<T>(path: string, body: unknown): Promise<T> {
  return call<T>(path, {
    method: 'DELETE',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

export function postText<T>(path: string, text: string, contentType = 'text/plain'): Promise<T> {
  return call<T>(path, {
    method: 'POST',
    headers: { 'Content-Type': contentType },
    body: text,
  });
}

export type Role = 'viewer' | 'operator' | 'admin';
export type TokenState = 'none' | 'set' | 'missing' | 'unreadable';

export interface MatchingSettings {
  link_strength: number;
  review_strength: number;
  review_cap: number;
  window_minutes: number;
}

export interface MacdSettings {
  disappear_after_days: number;
  detect_settle_secs: number;
  unconfirmed_alert_hours: number;
  plan_expiry_days: number;
  history_days: number;
  macd_retention_days: number;
  require_second_approver: boolean;
}

export interface AlertDeliveryStatus {
  state: string;
  open: number;
  reason: string | null;
  error: string | null;
  primary: string | null;
  last_ms: number | null;
  last_ok_ms: number | null;
}

export interface MacdEvent {
  id: number;
  from_state: string | null;
  to_state: string;
  closure_reason: string | null;
  actor: string;
  comment: string | null;
  at_ms: number;
}

export interface MacdRecord {
  id: number;
  kind: 'move' | 'add' | 'change' | 'delete';
  uid: string;
  ci_name: string;
  ci_type: string;
  ci_protected: boolean;
  attribute: string | null;
  from_value: string | null;
  to_value: string | null;
  origin: string;
  source_key: string | null;
  observed: boolean;
  state: 'requested' | 'approved' | 'done' | 'rejected';
  display_state: string;
  closure_reason: string | null;
  reason: string;
  requested_by: string;
  approver: string | null;
  comment: string | null;
  created_at: number;
  updated_at: number;
  approved_at: number | null;
  closed_at: number | null;
  events?: MacdEvent[];
}

export interface MacdListResponse {
  items: MacdRecord[];
  total: number;
  next_cursor: number | null;
  counts: {
    open: number;
    requested: number;
    approved: number;
    detected_adds_open: number;
    detected_overflow: number;
    detected_cap: number;
  };
  in_learning: boolean;
  learning_until_ms: number | null;
}

export interface AttrHistoryRow {
  id: number;
  attribute: string;
  old_value: string | null;
  new_value: string | null;
  deciding_source: string;
  at_ms: number;
}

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
  review_open: number;
  review_overflow: number;
  quarantine_open: number;
  quarantine_overflow: number;
  conflicts_open: number;
  conflicts_muted: number;
  silent_sources: number;
  macd_open: number;
  macd_requested: number;
  macd_approved: number;
  macd_detected_overflow: number;
  macd_in_learning: boolean;
  macd_learning_until_ms: number | null;
  macd_settings: MacdSettings;
  plans_pending: number;
  alerts: AlertDeliveryStatus;
  precedence_rules: number;
  matching: MatchingSettings;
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
  signin: {
    paired: boolean;
    issuer?: string;
    members?: string[];
    pairing_needed?: boolean;
    keys?: number;
    sessions?: number;
    failing?: string[];
  };
  https: HttpsState;
  you: { role: Role; name: string; source: string };
}

export interface CiSummary {
  uid: string;
  category: string;
  class: string;
  name: string;
  confirmed_name: string | null;
  confirmed_class: string | null;
  location: string | null;
  manufacturer: string | null;
  model: string | null;
  state: string;
  randomised: boolean;
  protected: boolean;
  conflict_count: number;
  fallback_count: number;
  macd_open: number;
  unexpected_flags: number;
  created: number;
  last_seen: number | null;
  source_count: number;
  sources: string[];
  quarantine_open: number;
  review_open: number;
  held_count: number;
  aliases: string[];
}

export interface AddressMatch {
  rid: number;
  source_system: string;
  source_instance: string;
  source_record_id: string;
  name: string | null;
  redacted: boolean;
  location: string | null;
  last_seen: number;
  ip: string;
  address_class: number;
  uid: string | null;
  xwalk_state: string | null;
}

export interface CiListResponse {
  items: CiSummary[];
  next_cursor: number | null;
  total: number;
  address_query: string | null;
  address_matches: AddressMatch[];
  facets: {
    categories: string[];
    classes: string[];
    locations: string[];
    sources: string[];
  };
}

export interface CiSourceView {
  rid: number | null;
  source_system: string;
  source_instance: string;
  source_record_id: string;
  authoritative: boolean;
  method: string;
  state: string;
  first_seen: number;
  last_seen: number;
  claimed_by_app: boolean;
  redacted: boolean;
  attrs: Record<string, unknown>;
  parent: { source_record_id: string; relation: string } | null;
  raw_available: boolean;
}

export interface QuarantineItem {
  id: number;
  uid: string;
  ci_name?: string | null;
  ci_class?: string | null;
  source_system: string;
  source_instance: string;
  source_record_id: string;
  conflict_kind: string;
  existing_value: string;
  incoming_value: string;
  detail: string | null;
  state: string;
  first_seen: number;
  last_seen: number;
  resolved_at?: number | null;
  resolved_by?: string | null;
}

export interface ReviewMember {
  source_system: string;
  source_instance: string;
  source_record_id: string;
  name: string | null;
  first_seen: number;
  last_seen: number;
  state: string;
}

export interface ReviewItem {
  id: number;
  kind: 'single' | 'address_group';
  reason: string;
  source_system: string;
  source_instance: string;
  source_record_id: string;
  location: string | null;
  candidates: string[];
  detail: string | null;
  redacted: boolean;
  state: string;
  first_seen: number;
  last_seen: number;
  resolved_at?: number | null;
  resolved_by?: string | null;
  resolution?: string | null;
  member_count: number;
  members: ReviewMember[];
}

export interface CatalogAttr {
  ci_type: string;
  name: string;
  cardinality: 'single' | 'set';
  value_type: 'text' | 'mac' | 'ip' | 'cidr' | 'port' | 'bool';
  allow_manual: boolean;
  manual_only: boolean;
  admin_only: boolean;
  detect: boolean;
  history: boolean;
  default_precedence: string[];
}

export interface CatalogResponse {
  attributes: CatalogAttr[];
  limits: {
    precedence_rules: number;
    pins_per_ci: number;
    manual_per_ci: number;
    conflict_mutes: number;
    default_hold_days: number;
  };
}

export interface PrecedenceRule {
  id?: number | null;
  position: number;
  ci_type: string;
  attribute: string;
  scope: string;
  sources: string[];
  silent: 'next' | 'hold';
  hold_days: number;
}

export interface PrecedenceResponse {
  rules: PrecedenceRule[];
  cap: number;
}

export interface FallbackInfo {
  definitive_source: string;
  definitive_value: string;
  age_secs: number;
}

export interface DifferingValue {
  source: string;
  source_system: string;
  source_instance: string;
  value: string;
  norm: string;
  last_seen: number;
}

export interface MuteInfo {
  reason: string;
  created_at: number;
  created_by: string;
  expires_at: number | null;
}

export interface OpenMacdInfo {
  id: number;
  to_value: string | null;
  source: string;
  state: string;
  created_at: number;
}

export interface AttrConflict {
  definitive_source: string;
  definitive_value: string;
  differing: DifferingValue[];
  muted: MuteInfo | null;
  open_macd: OpenMacdInfo | null;
  oldest_seen: number;
}

export interface ResolvedAttr {
  name: string;
  cardinality: 'single' | 'set';
  value_type: 'text' | 'mac' | 'ip' | 'cidr' | 'port' | 'bool';
  allow_manual: boolean;
  manual_only: boolean;
  admin_only: boolean;
  value: string | null;
  values: string[];
  deciding_source: string | null;
  decided_by_step: number | null;
  step_label: string | null;
  silent_mode: string;
  hold_days: number;
  stale: boolean;
  held: boolean;
  fallback: FallbackInfo | null;
  pin_source: string | null;
  manual_value: string | null;
  attr_protected: boolean;
  unexpected_flag: boolean;
  conflict: AttrConflict | null;
}

export interface ConflictItem {
  uid: string;
  ci_name: string;
  ci_type: string;
  protected: boolean;
  attribute: string;
  definitive_source: string;
  definitive_value: string;
  differing: DifferingValue[];
  muted: MuteInfo | null;
  open_macd: OpenMacdInfo | null;
  oldest_seen: number;
  age_secs: number;
}

export interface SilentFinding {
  kind: string;
  source_system: string;
  source_instance: string;
  last_seen: number;
  silent_secs: number;
}

export interface ConflictsResponse {
  items: ConflictItem[];
  next_cursor: number | null;
  total: number;
  total_open: number;
  total_muted: number;
  mute_cap: number;
  silent_findings: SilentFinding[];
  facets: {
    attributes: string[];
    ci_types: string[];
    sources: string[];
  };
}

export interface CiDetailResponse {
  ci: {
    uid: string;
    requested_uid: string;
    aliased: boolean;
    category: string;
    class: string;
    name: string;
    observed_name: string | null;
    confirmed_name: string | null;
    confirmed_class: string | null;
    location: string | null;
    manufacturer: string | null;
    model: string | null;
    state: string;
    randomised: boolean;
    protected: boolean;
    conflict_count: number;
    fallback_count: number;
    created: number;
    last_window: number;
    last_seen: number | null;
    last_seen_ms: number | null;
    days_seen: number;
    registry_device_id: string | null;
    aliases: { alias: string; at_ms: number; by_who: string; reverted: boolean }[];
    idents: { kind: string; value: string }[];
  };
  attributes: ResolvedAttr[];
  override_sources: string[];
  pin_override_count: number;
  pin_override_cap: number;
  manual_count: number;
  manual_cap: number;
  sources: CiSourceView[];
  diff_fields: string[];
  timeline: {
    type: 'window' | 'run';
    source_system: string;
    source_record_id: string;
    window?: number;
    first_window?: number;
    last_window?: number;
    kind?: string;
    outbound?: boolean;
    observed_at?: number;
    count?: number;
    gone?: boolean;
  }[];
  quarantine: QuarantineItem[];
  review: {
    id: number;
    reason: string;
    source_system: string;
    source_record_id: string;
    detail: string | null;
    redacted: boolean;
    state: string;
    last_seen: number;
  }[];
  decisions: {
    id: number;
    at_ms: number;
    kind: string;
    source_system: string | null;
    source_record_id: string | null;
    method: string | null;
    by_who: string;
    detail: string | null;
  }[];
  macd: MacdRecord[];
  history: AttrHistoryRow[];
  unexpected_flags: string[];
  policy?: { registry_device_id: string; node_path: string; href: string } | null;
}

export interface ClientPolicyItem {
  label?: string;
  name?: string;
  state?: string;
  detail?: string;
  summary?: string;
  value?: string;
  from?: string;
  untilUnixSeconds?: number | null;
}

export interface ClientPolicySection {
  id?: string;
  kind?: string;
  title?: string;
  label?: string;
  state?: string;
  summary?: string;
  items?: ClientPolicyItem[];
}

export interface ClientPolicyResponse {
  uid: string;
  registry_device_id: string;
  client?: string;
  device?: string | null;
  address?: string | null;
  mac?: string | null;
  identifiedBy?: string;
  matchedKey?: string | null;
  group: string | null;
  groupFrom: string | null;
  groupKey?: string | null;
  groups?: string[];
  precedence?: string[];
  sections: ClientPolicySection[];
  notes?: string[];
  node?: string | null;
  missingNodes?: string[];
}

export interface PlanRecord {
  source_system: string;
  source_instance: string;
  source_record_id: string;
  current_uid?: string | null;
  current_name?: string | null;
  current_state?: string | null;
}

/** What a plan will change, as the companion resolved it when the plan was made. */
export interface PlanPreview {
  uid?: string;
  ci_name?: string;
  attribute?: string;
  manual_value?: string | null;
  clear_manual?: boolean;
  pin_source?: string | null;
  clear_pin?: boolean;
  current?: { value: string | null; manual_value: string | null; pin_source: string | null };
  source_system?: string;
  source_instance?: string;
  source_record_id?: string;
  previous_uid?: string | null;
  previous_name?: string | null;
  previous_state?: string | null;
  target_uid?: string;
  target_name?: string;
  secondary_uid?: string;
  secondary_name?: string;
  records?: PlanRecord[];
  [key: string]: unknown;
}

export interface AgentPlan {
  id: string;
  plan_id: string;
  tool: string;
  action: string;
  summary: string;
  target_uid: string | null;
  preview: PlanPreview;
  reason: string;
  requested_by: string;
  state: 'pending' | 'applied' | 'discarded' | 'expired';
  human_apply_required: boolean;
  created_at: number;
  expires_at: number;
  ttl_seconds: number;
  decided_by?: string | null;
  decided_at?: number | null;
  result?: Record<string, unknown> | null;
}

export interface PlanListResponse {
  items: AgentPlan[];
  next_cursor: number | null;
  total: number;
  pending_count: number;
}

export interface ReviewListResponse {
  items: ReviewItem[];
  next_cursor: number | null;
  total: number;
  total_open: number;
  overflow: number;
  cap: number;
  reasons: string[];
  locations: string[];
}

export interface QuarantineListResponse {
  items: QuarantineItem[];
  total_open: number;
  overflow: number;
  cap: number;
}

export interface SourceSummary {
  source_system: string;
  source_instance: string;
  records: number;
  present: number;
  gone: number;
  last_seen: number | null;
  linked: number;
  held: number;
  muted: number;
  authoritative_override: boolean | null;
  identity_serials_override: boolean | null;
  locked_non_auth: boolean;
  silent: boolean;
  silent_secs: number | null;
}

export interface LocationMapping {
  location: string;
  source_system: string;
  source_instance: string;
  source_site_id: string;
  method: string;
  confidence: number;
  first_seen: number;
  last_seen: number;
}

export interface SourcesResponse {
  sources: SourceSummary[];
  locations: LocationMapping[];
  silent_findings: SilentFinding[];
}

export const DEVICE_CLASSES = [
  'computer',
  'phone',
  'tablet',
  'tv',
  'iot',
  'camera',
  'printer',
  'server',
  'hypervisor_host',
  'virtual_machine',
  'workload',
  'network',
  'unknown',
] as const;

export function when(ms: number | null | undefined): string {
  return ms ? new Date(ms).toLocaleString() : '-';
}

export function whenSec(sec: number | null | undefined): string {
  return sec ? new Date(sec * 1000).toLocaleString() : '-';
}

export function ageLabel(secs: number): string {
  if (secs < 60) return `${Math.max(0, Math.floor(secs))}s`;
  if (secs < 3600) return `${Math.floor(secs / 60)}m`;
  if (secs < 86400) return `${Math.floor(secs / 3600)}h`;
  return `${Math.floor(secs / 86400)}d`;
}

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MiB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GiB`;
}

export function newIdemKey(): string {
  const b = new Uint8Array(12);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}
