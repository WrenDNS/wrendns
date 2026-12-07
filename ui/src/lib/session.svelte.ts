// Who is signed in. Loaded from GET /auth/status on start and after sign-in/out.

import { api, setCsrf, whenSignedOut, type S } from './api';
import { notifyCompanionSignedOut } from './companions.svelte';

export const session = $state({
  loaded: false,
  /** The server can't be reached or answered with an error. */
  error: '',
  setupRequired: false,
  user: null as S['Me'] | null,
  /** Sign-in providers (OIDC) and whether the password form is offered here. */
  oidc: [] as S['OidcButton'][],
  localLogin: true,
});

export async function refreshSession() {
  try {
    const s = await api.status();
    session.setupRequired = s.setupRequired;
    session.user = s.user ?? null;
    session.oidc = s.oidc;
    session.localLogin = s.localLogin;
    setCsrf(s.csrfToken ?? undefined);
    session.error = '';
  } catch (e) {
    session.error = e instanceof Error ? e.message : String(e);
  } finally {
    session.loaded = true;
  }
}

/** After sign-in or setup. */
export function signedIn(r: S['LoginResponse']) {
  setCsrf(r.csrfToken);
  session.user = r.user;
  session.setupRequired = false;
}

export async function signOut() {
  // REQ: API-906 (T31.22, S6) — tell any open companion frame to end its session before logout.
  notifyCompanionSignedOut();
  let next: string | undefined;
  try {
    // REQ: API-004 — OIDC sessions also sign out at the provider.
    next = (await api.logout())?.logoutUrl ?? undefined;
  } finally {
    setCsrf(undefined);
    session.user = null;
  }
  if (next) location.href = next;
}

whenSignedOut(() => {
  notifyCompanionSignedOut();
  setCsrf(undefined);
  session.user = null;
});

const rank: Record<string, number> = { viewer: 0, operator: 1, admin: 2 };

export type PermVerb = 'read' | 'create' | 'update' | 'remove';

export function can(role: S['Role']): boolean {
  const u = session.user;
  if (!u || u.customRole) return false;
  const r = rank[u.role];
  return r !== undefined && r >= rank[role];
}

// REQ: API-004 (T36.3) — custom RBAC role helpers.
export function isCustomRole(): boolean {
  const u = session.user;
  return u !== null && (Boolean(u.customRole) || !(u.role in rank));
}

export function canPerm(kind: string, verb: PermVerb): boolean {
  const u = session.user;
  if (!u) return false;
  if (!isCustomRole() && u.role === 'admin') return true;
  if (u.permissions) return u.permissions.includes(`${kind}:${verb}`);
  return !isCustomRole() && (verb === 'read' ? can('viewer') : can('operator'));
}

export function canAnyWrite(kind: string): boolean {
  return canPerm(kind, 'create') || canPerm(kind, 'update') || canPerm(kind, 'remove');
}

const VERB_WORDS: Record<'create' | 'update' | 'remove', string> = {
  create: 'adding',
  update: 'changing',
  remove: 'removing',
};

export function permReason(kind: string, verb: 'create' | 'update' | 'remove', noun?: string): string | null {
  if (canPerm(kind, verb)) return null;
  const role = session.user?.role ?? 'unknown';
  return `Your role (${role}) doesn't allow ${VERB_WORDS[verb]} ${noun ?? kind} (needs ${kind}:${verb}).`;
}
