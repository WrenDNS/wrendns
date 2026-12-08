// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-004, API-016 (T36.6) — WebAuthn passkey helpers for node-held hosted second factors.
import type { S } from './api';

export const hasWebAuthn = typeof window !== 'undefined' && 'PublicKeyCredential' in window && Boolean(navigator.credentials);

const dec = (s: string) =>
  Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));

const enc = (b: ArrayBuffer | Uint8Array) =>
  btoa(String.fromCharCode(...(b instanceof Uint8Array ? b : new Uint8Array(b)))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

export async function createHostedPasskey(o: S['PasskeyRegisterBeginResponse'], label: string): Promise<S['PasskeyRegisterFinishRequest']> {
  const cred = (await navigator.credentials.create({
    publicKey: {
      challenge: dec(o.challenge),
      rp: { id: o.rpId, name: o.rpName },
      user: { id: dec(o.userId), name: o.userName, displayName: o.userName },
      pubKeyCredParams: o.pubKeyCredParams.map((alg) => ({ type: 'public-key', alg })),
      timeout: o.timeoutMs,
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error('Passkey registration cancelled.');
  const r = cred.response as AuthenticatorAttestationResponse;
  const id = r.getPublicKeyAlgorithm?.();
  const alg = id === -7 ? 'ES256' : id === -8 ? 'EdDSA' : '';
  const spki = r.getPublicKey?.();
  if (!alg || !spki) throw new Error('Unsupported passkey algorithm.');
  const ad = r.getAuthenticatorData?.();
  return {
    challenge: o.challenge,
    credentialId: cred.id,
    label: label.trim() || 'Passkey',
    alg,
    publicKey: enc(new Uint8Array(spki).slice(alg === 'ES256' ? -65 : -32)),
    clientDataJson: enc(r.clientDataJSON),
    ...(ad ? { authenticatorData: enc(ad) } : {}),
  };
}

export async function verifyHostedPasskey(challenge: string, rpId?: string): Promise<S['PasskeyAssertionInput']> {
  const cred = (await navigator.credentials.get({
    publicKey: { challenge: dec(challenge), ...(rpId ? { rpId } : {}), userVerification: 'preferred' },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error('Passkey verification cancelled.');
  const r = cred.response as AuthenticatorAssertionResponse;
  return {
    credentialId: cred.id,
    clientDataJson: enc(r.clientDataJSON),
    authenticatorData: enc(r.authenticatorData),
    signature: enc(r.signature),
  };
}
