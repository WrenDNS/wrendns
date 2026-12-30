// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: CLU-003, API-015 (ADR-045, owner decision 2026-12-29) — the changes that the primary may ask the password
// for, in words for the dialog. Only these requests are ever sent again with a password.

type Body = { username?: string; name?: string; role?: string; password?: string; resetTotp?: boolean; disabled?: boolean; allowBasicApi?: boolean };

const quoted = (s?: string) => (s ? ` “${s}”` : '');

function userChange(who: string, b: Body): string {
  const parts = [
    b.role && `the role ${b.role}`,
    b.password && 'a new password',
    b.resetTotp && 'two-factor sign-in reset',
    b.disabled === false && 'account enabled',
    b.disabled === true && 'account disabled',
    b.allowBasicApi && 'HTTP Basic allowed',
  ].filter(Boolean);
  return `Change the user${who}${parts.length ? `: ${parts.join(', ')}` : ''}`;
}

/** What `method path` changes, or `null` when it is none of these changes. `who`: the user a user ID stands for. */
export function identityChange(method: string, path: string, body: unknown, who?: string): string | null {
  const b = (body ?? {}) as Body;
  const p = path.split('?')[0].split('/').slice(1);
  let last: string;
  try {
    last = decodeURIComponent(p[p[0] === 'cloud' ? 3 : 1] ?? '');
  } catch {
    return null;
  }
  if (p[0] === 'users' && p.length === 1 && method === 'POST') return `Add the user${quoted(b.username)} with the role ${b.role}`;
  if (p[0] === 'users' && p.length === 2 && method === 'PATCH') return userChange(quoted(who ?? `number ${last}`), b);
  if (p[0] === 'tokens' && p.length === 1 && method === 'POST') return `Create the API token${quoted(b.name)} with admin rights`;
  if (p[0] === 'roles' && p.length === 1 && method === 'POST') return `Add the role${quoted(b.name)}`;
  if (p[0] === 'roles' && p.length === 2 && method === 'PATCH') return `Change the role${quoted(last)}`;
  if (p[0] === 'oidc-providers' && p.length === 2 && method === 'PUT') return `Save the sign-in provider${quoted(last)}, which decides who can sign in and with which role`;
  if (p[0] === 'cloud' && p[1] === 'hosted' && p[2] === 'subjects' && p.length >= 4) {
    if (p.length === 4) return method === 'PUT' ? `Give the cloud sign-in${quoted(last)} the role ${b.role}` : null;
    return `Change the ${p[4] === 'totp' ? 'authenticator' : 'passkeys'} of the cloud sign-in${quoted(last)}`;
  }
  // REQ: API-917 (ADR-1237 point 4) — what lets a companion ask, or gives it something.
  if (p[0] === 'name-grants' && (method === 'POST' || method === 'PATCH')) {
    if (/^(window|match|approve)$/.test(last) && p.length === 2) return 'Approve a companion that sets its own DNS names';
    if (last === 'confirm') return 'Confirm the companions of the backup';
    // REQ: API-918
    if (p[2] === 'certificate') return `Change the certificate of the companion${quoted(last)}`;
    if (p[2] === 'address' || (method === 'PATCH' && p.length === 2)) return `Change what the companion${quoted(last)} may do`;
  }
  // REQ: API-918
  if (p[0] === 'certificates' && p[1] === '_companions' && p[2] === 'revoke' && method === 'POST') return `Revoke the certificate for${quoted((b as { name?: string }).name)}`;
  return null;
}
