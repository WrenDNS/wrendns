// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906, OPS-014, CLU-004 (T31.21; ADR-1121 points 6, 8, 12; §7.14.2–7.14.6, §8.5) —
//! Per-node Ed25519 companion ticket signing keys sealed under the node's [`SecretStore`],
//! cluster-wide `registry_id`, compact `EdDSA` JWS ticket signing, cluster member JWKS & shell
//! origin discovery (`companions.keys` RPC), pairing bundle construction, and member-removal
//! companion token rotation.
//!
//! Nothing here runs on the DNS hot path (`CLU-004`). A locked secret store returns `503
//! secrets_locked` and never affects DNS answering.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::aead;
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use serde::{Deserialize, Serialize};
use wrendns_api::auth::{Role, companion_sid};
use wrendns_api::companions_api::{
    CompanionEntitlementAnswer, CompanionEntitlementStatement, CompanionJwk, CompanionJwks,
    CompanionKeys, CompanionMemberInfo, CompanionOriginCheck, CompanionOriginsStatus,
    CompanionPairingBundle, CompanionSelf, CompanionShellOrigins, CompanionTicketAnswer,
    CompanionTicketSignInput, same_site,
};
use wrendns_api::problem::{Code, Problem};
use wrendns_config::Config;
use wrendns_config::companion::{CompanionConfig, CompanionRecord, parse_upstream};
use wrendns_platform::{EndedReason, EntitlementStatus};
use wrendns_store::state::State;
use x509_parser::prelude::{FromDer as _, X509Certificate};

use crate::http::Sources;
use crate::secrets::{NodeKey, SecretStore};

/// Cluster RPC kind for exchanging each member's Ed25519 companion public JWKS, API URLs, TLS
/// pins, and HTTPS shell origins (§7.14.5, §8.5).
pub(crate) const KIND_KEYS: &str = "companions.keys";

/// Managed table kind storing the cluster-wide `registry_id` so every member shares one issuer.
pub(crate) const MANAGED_META_KIND: &str = "companion_meta";
const MANAGED_REGISTRY_NAME: &str = "registry_id";
/// Fallback local `meta` key for `registry_id` when running without managed writes yet.
const LOCAL_REGISTRY_META_KEY: &str = "companion.registry_id";
/// Local `meta` key holding this node's AEAD-sealed Ed25519 signing key ring.
const SIGNING_KEYS_META_KEY: &str = "companion.signing_keys";
const AEAD_SUBKEY_CONTEXT: &str = "wrendns companion signing key v1";
const AAD_PREFIX: &[u8] = b"wrendns-companion-keys\x01";

/// Automatic key rotation cadence: 90 days (§7.14.5, §8.5).
pub(crate) const ROTATE_AFTER_SECS: u64 = 90 * 86_400;
/// Announce the `next` key 24 hours before it begins signing (§7.14.5, §8.5).
pub(crate) const ANNOUNCE_NEXT_SECS: u64 = 24 * 3600;
/// Keep a `retiring` key in the JWKS for 24 hours after its last use (§7.14.5, §8.5).
pub(crate) const RETIRE_KEEP_SECS: u64 = 24 * 3600;
/// Ticket lifetime: `exp = iat + 60` (§7.14.4).
pub(crate) const TICKET_TTL_SECS: u64 = 60;
/// Stage 2 assertion lifetime: `exp = iat + 30` (§8.5).
pub(crate) const ASSERTION_TTL_SECS: u64 = 30;
/// Maximum serialized compact JWS ticket or assertion size: 4 KiB (§7.14.4, §8.5).
pub(crate) const MAX_TICKET_BYTES: usize = 4096;

const MAX_MEMBERS: usize = 32;
const MAX_KEYS_PER_MEMBER: usize = 3;
const MAX_API_PER_MEMBER: usize = 4;
/// The origins a member offers for its `api` list, before those it shares are put last and the list is
/// cut to [`MAX_API_PER_MEMBER`] ([`own_origins_first`]).
const MAX_API_OFFERED: usize = 12;
const MAX_PINS_PER_MEMBER: usize = 2;
const MAX_FRAME_ORIGINS: usize = 64;
const MAX_LAUNCH_ORIGINS: usize = 128;
const PEER_KEYS_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum KeyStatus {
    Current,
    Next,
    Retiring,
}

impl KeyStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Next => "next",
            Self::Retiring => "retiring",
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredKey {
    kid: String,
    pkcs8: Vec<u8>,
    pub_bytes: Vec<u8>,
    status: KeyStatus,
    created_at: u64,
    activated_at: u64,
    #[serde(default)]
    retire_at: Option<u64>,
}

#[derive(Default, Clone, Serialize, Deserialize)]
struct KeyRing {
    keys: Vec<StoredKey>,
}

#[derive(Serialize, Deserialize)]
struct SealedKeyRing {
    key_id: Vec<u8>,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
}

/// One node's public signing keys, API URLs, TLS pins, and HTTPS shell origins exchanged over
/// `companions.keys` RPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct NodeKeySnapshot {
    pub(crate) node: String,
    pub(crate) keys: Vec<CompanionJwk>,
    pub(crate) api: Vec<String>,
    pub(crate) tls_pins: Vec<String>,
    pub(crate) launch_origins: Vec<String>,
    /// REQ: API-906 (issue #559) — the node's own name (`[node] name`, or the host name), as one
    /// label. Absent from a member of an older build, and when the name is no valid label.
    #[serde(default)]
    pub(crate) label: Option<String>,
    /// REQ: API-906 (issue #558) — the ID of each companion's current token on this node. Absent from
    /// a member of an older build.
    #[serde(default)]
    pub(crate) tokens: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub(crate) primary: bool,
    /// REQ: API-906 (issue #559) — the origins in `api` that the node's administrator set for companions
    /// (`[api] companion_origins`).
    #[serde(default)]
    pub(crate) declared: Vec<String>,
    /// REQ: API-906 (issue #559) — the node's `https` `[api] public_url`, as an origin.
    #[serde(default)]
    pub(crate) public: Option<String>,
}

/// Serializes access to this node's sealed Ed25519 companion signing key ring.
#[derive(Debug, Default)]
pub(crate) struct KeyStore {
    lock: Mutex<()>,
}

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(crate) fn rfc3339_utc(unix_secs: u64) -> String {
    crate::companions::format_rfc3339_unix(i64::try_from(unix_secs).unwrap_or(0))
}

fn kid_of(pub_bytes: &[u8]) -> String {
    let d = digest(&SHA256, pub_bytes);
    URL_SAFE_NO_PAD.encode(&d.as_ref()[..16])
}

fn random_b64url_16() -> Result<String, Problem> {
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Problem::internal("CSPRNG failed"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn generate_ed25519(status: KeyStatus, now: u64) -> Result<StoredKey, Problem> {
    let rng = SystemRandom::new();
    let doc = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| Problem::internal("could not generate Ed25519 companion signing key"))?;
    let pair = Ed25519KeyPair::from_pkcs8(doc.as_ref())
        .map_err(|_| Problem::internal("generated Ed25519 key did not parse"))?;
    let pub_bytes = pair.public_key().as_ref().to_vec();
    let kid = kid_of(&pub_bytes);
    Ok(StoredKey {
        kid,
        pkcs8: doc.as_ref().to_vec(),
        pub_bytes,
        status,
        created_at: now,
        activated_at: now,
        retire_at: None,
    })
}

fn seal_ring(key: &NodeKey, ring: &KeyRing) -> Result<SealedKeyRing, Problem> {
    let sub = key.subkey(AEAD_SUBKEY_CONTEXT);
    let unbound = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &sub[..])
        .map_err(|_| Problem::internal("companion key cipher init failed"))?;
    let cipher = aead::LessSafeKey::new(unbound);
    let mut nonce_bytes = [0u8; aead::NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| Problem::internal("CSPRNG failed"))?;
    let mut aad = Vec::with_capacity(AAD_PREFIX.len() + 8);
    aad.extend_from_slice(AAD_PREFIX);
    aad.extend_from_slice(&key.key_id());
    let mut in_out = serde_json::to_vec(ring)
        .map_err(|e| Problem::internal(format!("serialize companion keys: {e}")))?;
    cipher
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce_bytes),
            aead::Aad::from(&aad),
            &mut in_out,
        )
        .map_err(|_| Problem::internal("could not seal companion signing keys"))?;
    Ok(SealedKeyRing {
        key_id: key.key_id().to_vec(),
        nonce: nonce_bytes.to_vec(),
        ciphertext: in_out,
    })
}

fn open_ring(key: &NodeKey, sealed: &SealedKeyRing) -> Result<KeyRing, Problem> {
    if sealed.key_id.as_slice() != key.key_id() {
        return Err(Problem::new(
            Code::SecretsLocked,
            "companion signing keys are encrypted under a different node secrets key",
        ));
    }
    let nonce_arr: [u8; aead::NONCE_LEN] = sealed
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| Problem::internal("corrupt companion signing key nonce"))?;
    let sub = key.subkey(AEAD_SUBKEY_CONTEXT);
    let unbound = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &sub[..])
        .map_err(|_| Problem::internal("companion key cipher init failed"))?;
    let cipher = aead::LessSafeKey::new(unbound);
    let mut aad = Vec::with_capacity(AAD_PREFIX.len() + 8);
    aad.extend_from_slice(AAD_PREFIX);
    aad.extend_from_slice(&key.key_id());
    let mut buf = sealed.ciphertext.clone();
    let plain = cipher
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce_arr),
            aead::Aad::from(&aad),
            &mut buf,
        )
        .map_err(|_| {
            Problem::new(
                Code::SecretsLocked,
                "companion signing keys could not be decrypted",
            )
        })?;
    serde_json::from_slice(plain)
        .map_err(|e| Problem::internal(format!("corrupt companion signing keys: {e}")))
}

fn secrets_locked(why: &str) -> Problem {
    Problem::new(
        Code::SecretsLocked,
        format!("cannot sign companion tickets while the secrets store is locked: {why}"),
    )
    .hint("Unlock the node's secrets store (docs/secrets.md); DNS answering is unaffected.")
}

impl KeyStore {
    fn load_or_init_locked(
        state: &State,
        secrets: &SecretStore,
        now: u64,
    ) -> Result<(KeyRing, bool), Problem> {
        let keys = secrets.keys().map_err(|e| secrets_locked(&e))?;
        let raw = state
            .meta_get(SIGNING_KEYS_META_KEY)
            .map_err(|e| Problem::internal(format!("read companion keys: {e}")))?;
        let (mut ring, mut dirty) = match raw {
            None => (KeyRing::default(), true),
            Some(text) => {
                let sealed: SealedKeyRing = serde_json::from_str(&text)
                    .map_err(|e| Problem::internal(format!("corrupt companion key row: {e}")))?;
                if sealed.key_id.as_slice() == keys.current.key_id() {
                    (open_ring(&keys.current, &sealed)?, false)
                } else if let Some(prev) = &keys.previous
                    && sealed.key_id.as_slice() == prev.key_id()
                {
                    // Transparently re-seal under the current node key.
                    (open_ring(prev, &sealed)?, true)
                } else {
                    return Err(secrets_locked(
                        "companion signing keys were sealed with an unavailable secrets key",
                    ));
                }
            }
        };

        // Prune retiring keys past their 24h window.
        let before = ring.keys.len();
        ring.keys.retain(|k| {
            k.status != KeyStatus::Retiring || k.retire_at.is_none_or(|until| until > now)
        });
        if ring.keys.len() != before {
            dirty = true;
        }

        // Ensure a `current` key exists and run automatic 90-day rotation lifecycle.
        if let Some(cur_idx) = ring
            .keys
            .iter()
            .position(|k| k.status == KeyStatus::Current)
        {
            let age = now.saturating_sub(ring.keys[cur_idx].activated_at);
            if age >= ROTATE_AFTER_SECS {
                // Promote `next` (or generate one) to `current`; retire old `current` for 24h.
                ring.keys[cur_idx].status = KeyStatus::Retiring;
                ring.keys[cur_idx].retire_at = Some(now.saturating_add(RETIRE_KEEP_SECS));
                if let Some(next_idx) = ring.keys.iter().position(|k| k.status == KeyStatus::Next) {
                    ring.keys[next_idx].status = KeyStatus::Current;
                    ring.keys[next_idx].activated_at = now;
                } else {
                    ring.keys.push(generate_ed25519(KeyStatus::Current, now)?);
                }
                dirty = true;
            } else if age >= ROTATE_AFTER_SECS.saturating_sub(ANNOUNCE_NEXT_SECS)
                && !ring.keys.iter().any(|k| k.status == KeyStatus::Next)
            {
                ring.keys.push(generate_ed25519(KeyStatus::Next, now)?);
                dirty = true;
            }
        } else {
            ring.keys.push(generate_ed25519(KeyStatus::Current, now)?);
            dirty = true;
        }

        // Cap to at most 3 keys per member (current + next + newest retiring).
        if ring.keys.len() > MAX_KEYS_PER_MEMBER {
            ring.keys.sort_by_key(|k| match k.status {
                KeyStatus::Current => (0u8, u64::MAX),
                KeyStatus::Next => (1, u64::MAX),
                KeyStatus::Retiring => (2, u64::MAX.saturating_sub(k.activated_at)),
            });
            ring.keys.truncate(MAX_KEYS_PER_MEMBER);
            dirty = true;
        }

        if dirty {
            let sealed = seal_ring(&keys.current, &ring)?;
            let text = serde_json::to_string(&sealed)
                .map_err(|e| Problem::internal(format!("encode companion keys: {e}")))?;
            state
                .meta_set(SIGNING_KEYS_META_KEY, Some(&text))
                .map_err(|e| Problem::internal(format!("save companion keys: {e}")))?;
        }
        Ok((ring, dirty))
    }

    /// Returns this node's public JWKs (`status`: `current`, `next`, `retiring`).
    pub(crate) fn public_jwks(
        &self,
        state: &State,
        secrets: &SecretStore,
        node: &str,
        now: u64,
    ) -> Result<Vec<CompanionJwk>, Problem> {
        let _g = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (ring, _) = Self::load_or_init_locked(state, secrets, now)?;
        Ok(ring
            .keys
            .iter()
            .take(MAX_KEYS_PER_MEMBER)
            .map(|k| CompanionJwk {
                kty: "OKP".to_owned(),
                crv: "Ed25519".to_owned(),
                x: URL_SAFE_NO_PAD.encode(&k.pub_bytes),
                kid: k.kid.clone(),
                alg: "EdDSA".to_owned(),
                key_use: "sig".to_owned(),
                node: node.to_owned(),
                status: k.status.as_str().to_owned(),
            })
            .collect())
    }

    /// Rotates this node's Ed25519 signing key immediately (admin on-demand rotation, §8.5).
    pub(crate) fn rotate_now(
        &self,
        state: &State,
        secrets: &SecretStore,
        node: &str,
        now: u64,
    ) -> Result<Vec<CompanionJwk>, Problem> {
        let _g = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        let keys = secrets.keys().map_err(|e| secrets_locked(&e))?;
        let (mut ring, _) = Self::load_or_init_locked(state, secrets, now)?;
        for k in &mut ring.keys {
            if k.status == KeyStatus::Current {
                k.status = KeyStatus::Retiring;
                k.retire_at = Some(now.saturating_add(RETIRE_KEEP_SECS));
            }
        }
        if let Some(next) = ring.keys.iter_mut().find(|k| k.status == KeyStatus::Next) {
            next.status = KeyStatus::Current;
            next.activated_at = now;
        } else {
            ring.keys.push(generate_ed25519(KeyStatus::Current, now)?);
        }
        ring.keys.retain(|k| {
            k.status != KeyStatus::Retiring || k.retire_at.is_none_or(|until| until > now)
        });
        if ring.keys.len() > MAX_KEYS_PER_MEMBER {
            ring.keys.sort_by_key(|k| match k.status {
                KeyStatus::Current => (0u8, u64::MAX),
                KeyStatus::Next => (1, u64::MAX),
                KeyStatus::Retiring => (2, u64::MAX.saturating_sub(k.activated_at)),
            });
            ring.keys.truncate(MAX_KEYS_PER_MEMBER);
        }
        let sealed = seal_ring(&keys.current, &ring)?;
        let text = serde_json::to_string(&sealed)
            .map_err(|e| Problem::internal(format!("encode companion keys: {e}")))?;
        state
            .meta_set(SIGNING_KEYS_META_KEY, Some(&text))
            .map_err(|e| Problem::internal(format!("save companion keys: {e}")))?;
        Ok(ring
            .keys
            .iter()
            .take(MAX_KEYS_PER_MEMBER)
            .map(|k| CompanionJwk {
                kty: "OKP".to_owned(),
                crv: "Ed25519".to_owned(),
                x: URL_SAFE_NO_PAD.encode(&k.pub_bytes),
                kid: k.kid.clone(),
                alg: "EdDSA".to_owned(),
                key_use: "sig".to_owned(),
                node: node.to_owned(),
                status: k.status.as_str().to_owned(),
            })
            .collect())
    }

    /// Signs a compact `EdDSA` JWS ticket using this node's current Ed25519 key (§7.14.4).
    pub(crate) fn sign_compact_ticket(
        &self,
        state: &State,
        secrets: &SecretStore,
        claims: &TicketClaims,
        now: u64,
    ) -> Result<String, Problem> {
        self.sign_compact_jws(state, secrets, "wrendns-companion-ticket+jwt", claims, now)
    }

    /// REQ: API-906 (T31.28, §8.5) — signs a compact `EdDSA` JWS `WrenDNS-Assertion` right before
    /// an upstream request is written (`typ: "wrendns-companion-assertion+jwt"`).
    pub(crate) fn sign_compact_assertion(
        &self,
        state: &State,
        secrets: &SecretStore,
        claims: &AssertionClaims,
        now: u64,
    ) -> Result<String, Problem> {
        self.sign_compact_jws(
            state,
            secrets,
            "wrendns-companion-assertion+jwt",
            claims,
            now,
        )
    }

    fn sign_compact_jws<T: Serialize>(
        &self,
        state: &State,
        secrets: &SecretStore,
        typ: &'static str,
        claims: &T,
        now: u64,
    ) -> Result<String, Problem> {
        #[derive(Serialize)]
        struct JwsHeader<'a> {
            alg: &'static str,
            typ: &'static str,
            kid: &'a str,
        }
        let (kid, pkcs8) = {
            let _g = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
            let (ring, _) = Self::load_or_init_locked(state, secrets, now)?;
            let cur = ring
                .keys
                .iter()
                .find(|k| k.status == KeyStatus::Current)
                .ok_or_else(|| Problem::internal("no current companion signing key"))?;
            (cur.kid.clone(), cur.pkcs8.clone())
        };
        let pair = Ed25519KeyPair::from_pkcs8(&pkcs8)
            .map_err(|_| Problem::internal("stored companion Ed25519 key failed to parse"))?;
        let header_json = serde_json::to_vec(&JwsHeader {
            alg: "EdDSA",
            typ,
            kid: &kid,
        })
        .map_err(|e| Problem::internal(format!("encode JWS header: {e}")))?;
        let payload_json = serde_json::to_vec(claims)
            .map_err(|e| Problem::internal(format!("encode JWS claims: {e}")))?;
        let header_b64 = URL_SAFE_NO_PAD.encode(&header_json);
        let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_json);
        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig = pair.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
        let compact = format!("{signing_input}.{sig_b64}");
        if compact.len() > MAX_TICKET_BYTES {
            return Err(Problem::internal(format!(
                "signed companion JWS exceeded {MAX_TICKET_BYTES} bytes ({})",
                compact.len()
            )));
        }
        Ok(compact)
    }
}

/// REQ: API-906 (T31.28, §8.5) — Exact Stage 2 `WrenDNS-Assertion` claim set.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct AssertionClaims {
    pub(crate) iss: String,
    pub(crate) aud: String,
    pub(crate) node: String,
    pub(crate) via: String,
    pub(crate) kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tenant: Option<String>,
    pub(crate) sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) cip: Option<String>,
    pub(crate) role: String,
    pub(crate) perms: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) amr: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) auth_time: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sid: Option<String>,
    pub(crate) htm: String,
    pub(crate) htu: String,
    pub(crate) iat: u64,
    pub(crate) exp: u64,
    pub(crate) jti: String,
}

/// Exact version 1 ticket claim set (§7.14.4). No `cip`, `htm`, or `htu`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TicketClaims {
    pub(crate) iss: String,
    pub(crate) aud: String,
    pub(crate) node: String,
    pub(crate) via: String,
    pub(crate) kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tenant: Option<String>,
    pub(crate) sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) email: Option<String>,
    pub(crate) role: String,
    pub(crate) perms: Vec<String>,
    pub(crate) amr: Vec<String>,
    pub(crate) auth_time: u64,
    pub(crate) sid: String,
    pub(crate) session_exp: u64,
    pub(crate) purpose: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) step_up_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) step_up_amr: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) step_up_action: Option<String>,
    pub(crate) nonce: String,
    pub(crate) iat: u64,
    pub(crate) exp: u64,
    pub(crate) jti: String,
}

/// Sanitizes this node's name to the contract v1 node-name form (`^[a-z0-9][a-z0-9-]{0,62}$`).
pub(crate) fn node_name_of(src: &Sources) -> String {
    let raw = src.cluster.as_deref().map_or_else(
        || src.config.load().node.name.to_string(),
        |c| c.identity.meta.node_id.clone(),
    );
    let cleaned: String = raw
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .take(63)
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "node-a".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Reads the cluster's cloud binding from `<data_dir>/cloud/binding.json`, if linked (and not
/// unlinked).
fn linked_binding(src: &Sources) -> Option<crate::cloud::binding::BindingFile> {
    let cfg = src.config.load();
    let kind = crate::cloud::identity::NodeKind {
        witness: src
            .cluster
            .as_deref()
            .is_some_and(|c| c.identity.meta.witness),
        ephemeral: cfg.cluster.ephemeral,
    };
    let id = crate::cloud::identity::Identity::open(
        std::path::Path::new(cfg.node.data_dir.as_str()),
        kind,
    )
    .ok()?;
    let file = id.load_binding().ok().flatten()?;
    file.state.unlink.is_none().then_some(file)
}

/// The linked cloud's `(tenant_id, slug, suffix)`.
pub(crate) fn cloud_binding_of(src: &Sources) -> Option<(String, String, String)> {
    let b = linked_binding(src)?.state.binding;
    Some((b.tenant_id, b.slug, b.suffix))
}

/// REQ: API-920 - the host that the cloud tunnel goes to, when the cluster is linked.
pub(crate) fn cloud_tunnel_host_of(src: &Sources) -> Option<String> {
    let host = linked_binding(src)?.state.binding.tunnel_host;
    (!host.is_empty()).then_some(host)
}

/// Reads the cluster's linked cloud tenant ID from `<data_dir>/cloud/binding.json`, if linked
/// (and not unlinked). Never blocks DNS and never touches the network.
pub(crate) fn cloud_tenant_of(src: &Sources) -> Option<String> {
    cloud_binding_of(src).map(|(tenant_id, _, _)| tenant_id)
}

/// REQ: API-906, CLD-912 (T31.21, T36.18, ADR-1121 point 17, §8.18) — evaluates a licensed
/// companion's cloud-signed entitlement against `PlatformService` (in-memory only, never on the
/// DNS query path and never waiting on the network).
pub(crate) fn evaluate_product_entitlement(
    src: &Sources,
    product: &str,
    now: u64,
) -> (EntitlementStatus, Option<Vec<u8>>) {
    let binding_tenant = cloud_tenant_of(src);
    let linked = binding_tenant.is_some();
    let (mut status, mut bundle) = src.platform.evaluate_entitlement(linked, product, now);
    if let Some(expected_tenant) = binding_tenant {
        // Cluster is linked on disk; if PlatformService has not yet adopted any link state,
        // there is no active entitlement for this product yet (`NotLicensed`, not `NeedsCloudLink`).
        if status == EntitlementStatus::NeedsCloudLink {
            status = EntitlementStatus::NotLicensed;
            bundle = None;
        } else if let Some(stored) = src.platform.stored_entitlement(product)
            && stored.statement.tenant != expected_tenant
        {
            // Defense-in-depth: never honor an entitlement belonging to another tenant.
            status = EntitlementStatus::NotLicensed;
            bundle = None;
        }
    }
    (status, bundle)
}

/// REQ: API-906 (T31.20, §8.8) — `wrendns_companion_entitlement_days_left{companion}` for each
/// licensed companion that has a number of days.
pub(crate) fn render_entitlement_metrics(
    src: &Sources,
    w: &mut wrendns_telemetry::prom::PromWriter,
) {
    let cfg = src.config.load();
    let now = src.cloud.now_unix();
    let samples: Vec<(&str, u64)> = cfg
        .companion
        .iter()
        .filter(|c| c.enabled && !c.link)
        .filter_map(|c| {
            let product = c.product.as_ref()?;
            let (status, _) = evaluate_product_entitlement(src, product.as_str(), now);
            Some((c.id.as_str(), status.days_left()?))
        })
        .collect();
    if samples.is_empty() {
        return;
    }
    w.family(
        "wrendns_companion_entitlement_days_left",
        "gauge",
        "Days left of a licensed companion's entitlement, in its paid period or a grace; 0 when it ended.",
    );
    for (companion, days) in samples {
        w.sample(
            "wrendns_companion_entitlement_days_left",
            &[("companion", companion)],
            days,
        );
    }
}

/// Converts a refusing [`EntitlementStatus`] into an RFC 9457 [`Problem`] (`403`) with a clear
/// operator hint naming the reason (`companion_needs_cloud_link` or `companion_not_licensed`).
pub(crate) fn entitlement_refusal_problem(
    companion_id: &str,
    product: &str,
    status: &EntitlementStatus,
) -> Problem {
    match status {
        EntitlementStatus::NeedsCloudLink => Problem::new(
            Code::CompanionNeedsCloudLink,
            format!(
                "licensed companion `{companion_id}` (product `{product}`) requires this cluster to be linked to WrenDNS Cloud"
            ),
        )
        .hint("Link this cluster to WrenDNS Cloud in Settings -> WrenDNS Cloud, or register the companion disabled."),
        EntitlementStatus::NotLicensed => Problem::new(
            Code::CompanionNotLicensed,
            format!(
                "no active WrenDNS Cloud entitlement for companion `{companion_id}` (product `{product}`)"
            ),
        )
        .hint("Verify your subscription for this product in WrenDNS Cloud and wait for the platform entitlement sync."),
        EntitlementStatus::OtherClusters => Problem::new(
            Code::CompanionNotLicensed,
            format!(
                "the WrenDNS Cloud entitlement for companion `{companion_id}` (product `{product}`) is for other clusters"
            ),
        )
        .hint("Add this cluster to the product's licence in WrenDNS Cloud."),
        EntitlementStatus::Ended { reason } => {
            let why = match reason {
                EndedReason::BillingGraceExpired => "billing grace period has expired",
                EndedReason::OfflineGraceExpired => "offline grace period has expired",
                EndedReason::KeyRevoked => {
                    "its signing key was revoked in the platform key manifest"
                }
            };
            Problem::new(
                Code::CompanionNotLicensed,
                format!(
                    "WrenDNS Cloud entitlement for companion `{companion_id}` (product `{product}`) has ended: {why}"
                ),
            )
            .hint("Renew or refresh this product's entitlement in WrenDNS Cloud.")
        }
        _ => Problem::new(
            Code::CompanionNotLicensed,
            format!("companion `{companion_id}` (product `{product}`) is not entitled"),
        ),
    }
}

/// REQ: API-906, CLD-912 (T31.21, T36.18, ADR-1121 point 17, §8.18) — checks that a licensed
/// companion has an active or in-grace entitlement in `PlatformService`.
pub(crate) fn check_product_entitlement(
    src: &Sources,
    companion_id: &str,
    product: &str,
    now: u64,
) -> Result<EntitlementStatus, Problem> {
    let (status, _) = evaluate_product_entitlement(src, product, now);
    if status.permits_access() {
        return Ok(status);
    }
    Err(entitlement_refusal_problem(companion_id, product, &status))
}

/// REQ: API-906, CLD-912 (T31.21, ADR-1121 point 17, §7.14.4, §8.5) — returns the `tenant` claim
/// for tickets and Stage 2 B4 `WrenDNS-Assertion` headers:
/// * For a licensed companion (`product: Some(p)`), populated from the active entitlement's
///   `tenant` (verified equal to the cluster's linked cloud tenant).
/// * For an unlicensed companion (`product: None`), `None` when unlinked (or the linked cluster's
///   cloud tenant when linked per §7.14.4 / §8.5).
pub(crate) fn tenant_for_companion(src: &Sources, entry: &CompanionConfig) -> Option<String> {
    if let Some(product) = &entry.product {
        let expected = cloud_tenant_of(src)?;
        let stored = src.platform.stored_entitlement(product.as_str())?;
        (stored.statement.tenant == expected).then_some(stored.statement.tenant)
    } else {
        cloud_tenant_of(src)
    }
}

fn format_origin_with_scheme(scheme: &str, host: &str, port: u16) -> Option<String> {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h.contains('/') || h.contains('@') || h.contains(char::is_whitespace) {
        return None;
    }
    let bracketed = if h.contains(':') && !h.starts_with('[') {
        format!("[{h}]")
    } else {
        h
    };
    let default_port = if scheme == "https" { 443 } else { 80 };
    if port == default_port {
        Some(format!("{scheme}://{bracketed}"))
    } else {
        Some(format!("{scheme}://{bracketed}:{port}"))
    }
}

/// The non-wildcard names of the API certificate; empty without `[api.tls]`.
fn api_cert_names(cfg: &wrendns_config::Config) -> Vec<String> {
    let Some(tls) = &cfg.api.tls else {
        return Vec::new();
    };
    let cert_path = tls.cert.as_ref().map_or_else(
        || crate::api_tls::self_signed_paths(std::path::Path::new(cfg.node.data_dir.as_str())).0,
        |p| std::path::PathBuf::from(p.as_str()),
    );
    cert_sans_and_spki_pin(&cert_path).names
}

/// REQ: API-912 (ADR-1160 point 5) — the names this node's UI is served under that a block must
/// not cover: the cloud names (shared, node, DNS site) and the API certificate's names.
pub(crate) fn ui_names_of(src: &Sources) -> Vec<String> {
    use crate::cloud::hosted_cert::{own_ui_site, site_of, ui_site_of};
    use crate::cloud::runtime::decode_hex_8;
    let cfg = src.config.load();
    let mut names = api_cert_names(&cfg);
    if let Some((_, slug, suffix)) = cloud_binding_of(src) {
        names.push(format!("{slug}.{suffix}"));
        names.push(format!("{}.{slug}.{suffix}", node_name_of(src)));
        names.push(site_of(&slug, &suffix));
        let data_dir = std::path::Path::new(cfg.node.data_dir.as_str());
        names.extend(own_ui_site(data_dir, &slug, &suffix));
        if let Some(c) = src.cluster.as_deref()
            && let Some(cluster) = decode_hex_8(&c.identity.meta.cluster_id)
        {
            for member in c.identity.registry() {
                if let Some(node) = decode_hex_8(&member.node_id) {
                    names.push(ui_site_of(&slug, &suffix, cluster, node));
                }
            }
        }
    }
    names
}

/// REQ: API-906 (T31.27, §8.6, §8.10) — collects this node's verified shell origins for `Host`
/// checking on `/c/`, `frame-ancestors`, and `/assets/` CSP narrowing.
pub(crate) fn shell_origins_of(src: &Sources, https: bool, relayed: bool) -> Vec<String> {
    let cfg = src.config.load();
    let node = node_name_of(src);
    let mut set: BTreeSet<String> = BTreeSet::new();
    let scheme = if https { "https" } else { "http" };
    let port = cfg.api.listen.port();

    if let Some((_, slug, suffix)) = cloud_binding_of(src)
        && https
    {
        if let Some(o) = format_https_origin(&format!("{slug}.{suffix}"), 443) {
            set.insert(o);
        }
        if let Some(o) = format_https_origin(&format!("{node}.{slug}.{suffix}"), 443) {
            set.insert(o);
        }
    }
    if relayed {
        return set.into_iter().collect();
    }

    if let Some(pub_url) = cfg.api.public_url.as_deref()
        && let Ok(parsed) = parse_upstream(pub_url.trim_end_matches('/'))
        && parsed.https == https
    {
        set.insert(parsed.origin());
    }
    if https {
        // Wildcard names are for API-call origins only (issue 310): never a shell origin.
        for name in api_cert_names(&cfg) {
            if let Some(o) = format_https_origin(&name, port) {
                set.insert(o);
            }
        }
    }
    if let Some(dom) = cfg
        .local
        .device_domain
        .as_deref()
        .filter(|d| !d.trim().is_empty())
    {
        let fqdn = format!("{node}.{}", dom.trim().trim_matches('.'));
        if let Some(o) = format_origin_with_scheme(scheme, &fqdn, port) {
            set.insert(o);
        }
    }
    if let Some(o) = format_origin_with_scheme(scheme, &format!("{node}.local"), port) {
        set.insert(o);
    }
    if !cfg.api.listen.ip().is_unspecified()
        && let Some(o) = format_origin_with_scheme(scheme, &cfg.api.listen.ip().to_string(), port)
    {
        set.insert(o);
    }
    // Loopback names are always valid local shell origins on the listening port.
    for lo in ["localhost", "127.0.0.1", "::1"] {
        if let Some(o) = format_origin_with_scheme(scheme, lo, port) {
            set.insert(o);
        }
    }
    set.into_iter().collect()
}

/// REQ: API-906 (T31.27, §8.6) — verifies `host_header` against this node's shell origins and
/// returns the canonical origin (`scheme://host[:port]`) if matched, or `None` (`421`).
pub(crate) fn verify_shell_origin(
    src: &Sources,
    host_header: &str,
    https: bool,
    relayed: bool,
) -> Option<String> {
    let raw = host_header.trim();
    if raw.is_empty()
        || raw.contains('/')
        || raw.contains('@')
        || raw.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return None;
    }
    let scheme = if https { "https" } else { "http" };
    let default_port = if https { 443 } else { 80 };
    let (host, port) = if let Some(after) = raw.strip_prefix('[') {
        let (ip, rest) = after.split_once(']')?;
        let port = match rest {
            "" => default_port,
            p => p.strip_prefix(':')?.parse::<u16>().ok()?,
        };
        (ip, port)
    } else if let Some((h, p)) = raw.rsplit_once(':') {
        let port = p.parse::<u16>().ok()?;
        (h, port)
    } else {
        (raw, default_port)
    };
    let candidate = format_origin_with_scheme(scheme, host, port)?;
    let allowed = shell_origins_of(src, https, relayed);
    if allowed.iter().any(|o| o == &candidate) {
        return Some(candidate);
    }
    // When `[api] listen` is on ephemeral port 0 (e.g. in tests), also accept loopback on any
    // non-zero port if the configured listen port is 0.
    let cfg = src.config.load();
    if !relayed
        && cfg.api.listen.port() == 0
        && matches!(
            host.trim_end_matches('.').to_ascii_lowercase().as_str(),
            "localhost" | "127.0.0.1" | "::1"
        )
    {
        return Some(candidate);
    }
    None
}

/// Generates a 22-char base64url random ID (16 random bytes) for `jti` / `WrenDNS-Request-Id`.
pub(crate) fn random_id_22() -> Result<String, Problem> {
    random_b64url_16()
}

/// Reads or creates the cluster's stable `registry_id` (16 random bytes, base64url, 22 chars).
/// Stored in the replicated `managed` table (`companion_meta` / `registry_id`) when writable so
/// every cluster member shares the same issuer `wrendns:reg:<registry_id>`.
pub(crate) fn ensure_registry_id(src: &Sources) -> Result<String, Problem> {
    let state = src
        .auth
        .get()
        .map(|a| a.state().clone())
        .ok_or_else(|| Problem::unavailable("state store is not ready"))?;
    if let Some(existing) = read_registry_id(&state) {
        return Ok(existing);
    }
    let id = random_b64url_16()?;
    let now = now_secs();
    let body = serde_json::json!({ "registryId": id }).to_string();
    let is_replica = src.cluster.as_deref().is_some_and(|c| !c.is_primary());
    if !is_replica {
        let _ = state.put_managed(
            MANAGED_META_KIND,
            MANAGED_REGISTRY_NAME,
            &body,
            None,
            None,
            now,
            "system:companions",
        );
    }
    let _ = state.meta_set(LOCAL_REGISTRY_META_KEY, Some(&id));
    Ok(id)
}

/// Read-only lookup of the cluster's `registry_id`, if already initialized.
pub(crate) fn read_registry_id(state: &State) -> Option<String> {
    if let Ok(Some(id)) = state.meta_get(LOCAL_REGISTRY_META_KEY)
        && !id.is_empty()
    {
        return Some(id);
    }
    if let Ok(rows) = state.managed(MANAGED_META_KIND) {
        for r in rows {
            if r.name == MANAGED_REGISTRY_NAME
                && let Ok(v) = serde_json::from_str::<serde_json::Value>(&r.body)
                && let Some(id) = v.get("registryId").and_then(serde_json::Value::as_str)
                && !id.is_empty()
            {
                return Some(id.to_owned());
            }
        }
    }
    None
}

fn format_https_origin(host: &str, port: u16) -> Option<String> {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h.contains('/') || h.contains('@') || h.contains(char::is_whitespace) {
        return None;
    }
    let bracketed = if h.contains(':') && !h.starts_with('[') {
        format!("[{h}]")
    } else {
        h
    };
    if port == 443 {
        Some(format!("https://{bracketed}"))
    } else {
        Some(format!("https://{bracketed}:{port}"))
    }
}

fn origin_host(origin: &str) -> &str {
    let rest = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .unwrap_or(origin);
    if let Some(after) = rest.strip_prefix('[') {
        after.split(']').next().unwrap_or("")
    } else {
        rest.split(':').next().unwrap_or("")
    }
}

/// What the API certificate says about the node's names and key.
#[derive(Debug, Default)]
struct CertFacts {
    /// The exact (non-wildcard) DNS names and the IP addresses of the SANs.
    names: Vec<String>,
    /// REQ: API-906 (issue 310) - the `<rest>` of each one-label wildcard SAN `*.<rest>`.
    wildcard_suffixes: Vec<String>,
    /// `spki_sha256:<b64u>` of the leaf key, when the certificate parses.
    pin: Option<String>,
}

/// REQ: API-906 (issue 310) - the `<rest>` of a one-label wildcard SAN: `*` is the whole left-most
/// label, `<rest>` has at least one dot and no other `*`, and every label of it is a valid LDH
/// label. `*.com`, `f*.example.com` and `*.*.example.com` give `None`.
fn wildcard_suffix(san: &str) -> Option<String> {
    let lower = san.trim().trim_end_matches('.').to_ascii_lowercase();
    let rest = lower.strip_prefix("*.")?;
    if !rest.contains('.') || rest.len() > 251 || !rest.split('.').all(is_ldh_label) {
        return None;
    }
    Some(rest.to_owned())
}

/// A valid single DNS label in letters, digits and hyphens (`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`).
fn is_ldh_label(l: &str) -> bool {
    let b = l.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
}

/// REQ: API-906 (issue 310) - this node's own name as one DNS label, for the name a wildcard
/// certificate covers: the effective `[node] name` (the host name when empty), which is the name
/// the node has a record under, never the cluster's node ID. `None` when it is not a valid single
/// label (a dotted host name, an empty one, odd characters).
fn effective_node_label(cfg: &wrendns_config::Config) -> Option<String> {
    let name = crate::http::node_name(cfg).trim().to_ascii_lowercase();
    is_ldh_label(&name).then_some(name)
}

fn cert_sans_and_spki_pin(cert_path: &std::path::Path) -> CertFacts {
    let Ok(pem_bytes) = std::fs::read(cert_path) else {
        return CertFacts::default();
    };
    let Some(Ok(first)) = CertificateDer::pem_slice_iter(&pem_bytes).next() else {
        return CertFacts::default();
    };
    let Ok((_, cert)) = X509Certificate::from_der(first.as_ref()) else {
        return CertFacts::default();
    };
    let spki = cert.public_key().raw;
    let spki_hash = URL_SAFE_NO_PAD.encode(digest(&SHA256, spki).as_ref());
    let pin = format!("spki_sha256:{spki_hash}");
    let mut names = Vec::new();
    let mut wildcard_suffixes = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for g in &san.value.general_names {
            match g {
                x509_parser::extensions::GeneralName::DNSName(d) => {
                    if d.contains('*') {
                        if let Some(rest) = wildcard_suffix(d)
                            && !wildcard_suffixes.contains(&rest)
                        {
                            wildcard_suffixes.push(rest);
                        }
                    } else {
                        names.push((*d).to_owned());
                    }
                }
                x509_parser::extensions::GeneralName::IPAddress(b) => {
                    if b.len() == 4 {
                        let ip = std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                        names.push(ip.to_string());
                    } else if b.len() == 16
                        && let Ok(arr) = <[u8; 16]>::try_from(*b)
                    {
                        let ip = std::net::Ipv6Addr::from(arr);
                        names.push(ip.to_string());
                    }
                }
                _ => {}
            }
        }
    }
    CertFacts {
        names,
        wildcard_suffixes,
        pin: Some(pin),
    }
}

/// REQ: API-906 (issues 310 and 559; owner decisions 2026-12-08 and 2026-12-30) - the order of a
/// member's `api` list, none twice:
/// 1. `companion_origins` (`[api]`), in file order;
/// 2. the names derived per node: wildcard expansions, then `<node>.<device_domain>` (`derived`). They
///    are guesses: the node can't tell whether they lead to it (its own addresses are unknown in a
///    container or behind a translation, and a shared address is on one node's interface), so they
///    never come before what the administrator set for companions;
/// 3. the rest of `launch`: names first (sorted), then IP origins (sorted), then `local_name` (the
///    `<node>.local` origin);
/// 4. the `https` `public_url`, which the nodes of a cluster usually share.
///
/// Of a node on its own (`alone`) the `public_url` is its own name and stays second. What members do
/// share, and the cut to [`MAX_API_PER_MEMBER`], is for [`own_origins_first`], which sees them all.
///
/// `id_named` is a launch origin built from the cluster node ID, which has no record when the node's
/// own name is known: it is left out of the list.
///
/// `launch` is the web UI's launch set and is not changed here: tiers 1 and 2's new names are API-call
/// origins only.
fn ordered_api_origins(
    alone: bool,
    companion: &[String],
    public: Option<&str>,
    derived: &[String],
    launch: &BTreeSet<String>,
    local_name: Option<&str>,
    id_named: Option<&str>,
) -> Vec<String> {
    fn push(out: &mut Vec<String>, o: &str) {
        if out.len() < MAX_API_OFFERED && !out.iter().any(|x| x == o) {
            out.push(o.to_owned());
        }
    }
    let mut out: Vec<String> = Vec::new();
    for o in companion {
        push(&mut out, o);
    }
    let last =
        public.filter(|p| !alone && !out.iter().any(|o| o == p) && !derived.iter().any(|o| o == p));
    for o in public
        .filter(|_| alone)
        .into_iter()
        .chain(derived.iter().map(String::as_str))
    {
        push(&mut out, o);
    }
    let is_ip = |o: &&String| origin_host(o).parse::<std::net::IpAddr>().is_ok();
    let (ips, names): (Vec<&String>, Vec<&String>) = launch.iter().partition(is_ip);
    for o in names
        .into_iter()
        .filter(|o| ![local_name, id_named, last].contains(&Some(o.as_str())))
    {
        push(&mut out, o);
    }
    for o in ips.into_iter().filter(|o| last != Some(o.as_str())) {
        push(&mut out, o);
    }
    if let Some(o) = local_name {
        push(&mut out, o);
    }
    if let Some(o) = last {
        out.truncate(MAX_API_OFFERED - 1);
        push(&mut out, o);
    }
    out
}

/// The rest of `origin`'s host after the label `label`, when it begins with that label. Never for an
/// address, whose first number can look like a label.
fn after_label<'a>(origin: &'a str, label: Option<&str>) -> Option<&'a str> {
    let host = origin_host(origin);
    if host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    host.strip_prefix(label?)?.strip_prefix('.')
}

/// What several members list, for [`own_origins_first`].
struct Listed<'a> {
    members: &'a [NodeKeySnapshot],
    /// How many members list each origin.
    by: BTreeMap<&'a str, usize>,
}

impl<'a> Listed<'a> {
    fn of(members: &'a [NodeKeySnapshot]) -> Self {
        let mut by = BTreeMap::new();
        for m in members {
            for o in m.api.iter().map(String::as_str).collect::<BTreeSet<_>>() {
                *by.entry(o).or_default() += 1;
            }
        }
        Self { members, by }
    }

    /// The label of `m`, unless another member has the same one (a host name left at its default).
    fn label<'m>(&self, m: &'m NodeKeySnapshot) -> Option<&'m str> {
        let alike = self.members.iter().filter(|x| x.label == m.label).count();
        m.label.as_deref().filter(|_| alike == 1)
    }

    /// Whether a call to `o` reaches `m` alone, as far as the lists can tell.
    ///
    /// - What only `m` lists is its own.
    /// - What `m`'s administrator set for companions stays its own, whoever else lists it: only when
    ///   every member set the same is it one name for all of them.
    /// - A name that begins with `m`'s label is its own when the certificate names every node: each
    ///   other member that lists it has its own name in the same domain listed too. A label such as
    ///   `dns` does not make the cluster's shared name one node's.
    fn is_own(&self, m: &NodeKeySnapshot, o: &str) -> bool {
        if self.by.get(o).is_none_or(|n| *n < 2) {
            return true;
        }
        let set = |x: &NodeKeySnapshot| x.declared.iter().any(|d| d == o);
        if set(m) {
            return !self.members.iter().all(set);
        }
        let Some(domain) = after_label(o, self.label(m)) else {
            return false;
        };
        self.members
            .iter()
            .filter(|x| x.node != m.node && x.api.iter().any(|a| a == o))
            .all(|x| {
                let named = |a: &String| after_label(a, self.label(x)) == Some(domain);
                x.public.as_deref() != Some(o) && x.api.iter().any(named)
            })
    }
}

/// REQ: API-906 (issue 559; owner decision 2026-12-30) - each member's final `api` list: its own origins
/// in its order ([`Listed::is_own`]), then those that it shares, because a call to one can reach another
/// member, and of these the `public_url` last. At most [`MAX_API_PER_MEMBER`]: over it `*.local` goes
/// first (few resolvers outside a desktop know it), then the last of the names and addresses that the
/// node worked out. The `public_url` keeps its place, and gives way only to origins that the
/// administrator set for companions.
pub(crate) fn own_origins_first(snapshots: &[NodeKeySnapshot]) -> Vec<Vec<String>> {
    let listed = Listed::of(snapshots);
    snapshots
        .iter()
        .map(|s| {
            let (mut out, mut shared): (Vec<String>, Vec<String>) =
                s.api.iter().cloned().partition(|o| listed.is_own(s, o));
            let public = |o: &String| s.public.as_ref() == Some(o);
            let set = |o: &String| s.declared.contains(o);
            shared.sort_by_key(|o| (public(o), !set(o)));
            out.extend(shared);
            let local = |o: &String| origin_host(o).rsplit('.').next() == Some("local");
            while out.len() > MAX_API_PER_MEMBER {
                let i = out
                    .iter()
                    .rposition(|o| local(o) && !set(o))
                    .or_else(|| out.iter().rposition(|o| !set(o) && !public(o)))
                    .or_else(|| out.iter().rposition(|o| !set(o)))
                    .unwrap_or(out.len() - 1);
                out.remove(i);
            }
            out
        })
        .collect()
}

/// The `[api] companion_origins` in their normal form.
fn declared_origins(cfg: &Config) -> Vec<String> {
    cfg.api
        .companion_origins
        .iter()
        .filter_map(|o| wrendns_config::normalize_companion_origin(o.as_str()).ok())
        .collect()
}

/// The origin of the `[api] public_url`, when it is `https`.
fn public_origin_of(cfg: &Config) -> Option<String> {
    let url = cfg.api.public_url.as_deref()?;
    let parsed = parse_upstream(url.trim_end_matches('/')).ok()?;
    parsed.https.then(|| parsed.origin())
}

/// Computes this node's local HTTPS launch origins, API list, and TLS pins without accessing
/// `SecretStore` (wildcard SANs remain excluded by design, #310 / #395). `alone`: see
/// [`ordered_api_origins`]; the API list holds up to [`MAX_API_OFFERED`].
#[allow(clippy::too_many_lines)]
pub(crate) fn local_launch_origins(
    cfg: &Config,
    node: &str,
    alone: bool,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut launch_set: BTreeSet<String> = BTreeSet::new();
    let mut tls_pins: Vec<String> = Vec::new();
    // REQ: API-906 (issue 310) - API-call origins; none of them reaches `launch_set`.
    let companion_origins = declared_origins(cfg);
    let public_origin = public_origin_of(cfg);
    let mut derived: Vec<String> = Vec::new();
    let mut local_name: Option<String> = None;
    let mut id_named: Option<String> = None;

    launch_set.extend(public_origin.clone());

    let port = cfg.api.listen.port();
    if let Some(tls) = &cfg.api.tls {
        let cert_path = tls.cert.as_ref().map_or_else(
            || {
                crate::api_tls::self_signed_paths(std::path::Path::new(cfg.node.data_dir.as_str()))
                    .0
            },
            |p| std::path::PathBuf::from(p.as_str()),
        );
        let facts = cert_sans_and_spki_pin(&cert_path);
        for name in facts.names {
            if let Some(origin) = format_https_origin(&name, port) {
                launch_set.insert(origin);
            }
        }
        // A one-label wildcard SAN `*.<rest>` is expanded with this node's own name (not its
        // cluster ID, which has no record): `https://<name>.<rest>[:port]`.
        if let Some(label) = effective_node_label(cfg) {
            for rest in &facts.wildcard_suffixes {
                // A host name is at most 253 bytes.
                if label.len() + 1 + rest.len() <= 253
                    && let Some(origin) = format_https_origin(&format!("{label}.{rest}"), port)
                {
                    derived.push(origin);
                }
            }
        }
        if !tls.self_signed && tls.cert.is_some() {
            tls_pins.push("webpki".to_owned());
        }
        if let Some(pin) = facts.pin
            && tls_pins.len() < MAX_PINS_PER_MEMBER
        {
            tls_pins.push(pin);
        }
        if let Some(dom) = cfg
            .local
            .device_domain
            .as_deref()
            .filter(|d| !d.trim().is_empty())
        {
            let fqdn = format!("{node}.{}", dom.trim().trim_matches('.'));
            let id_origin = format_https_origin(&fqdn, port);
            if let Some(origin) = &id_origin {
                launch_set.insert(origin.clone());
            }
            // The API list takes the name the node has a record under (its own name), not the
            // cluster ID; without a valid label the ID name stays in the last tier.
            if let Some(label) = effective_node_label(cfg) {
                id_named = id_origin;
                if let Some(origin) =
                    format_https_origin(&format!("{label}.{}", dom.trim().trim_matches('.')), port)
                {
                    id_named = id_named.filter(|o| *o != origin);
                    derived.push(origin);
                }
            }
        }
        if !cfg.api.listen.ip().is_unspecified()
            && let Some(origin) = format_https_origin(&cfg.api.listen.ip().to_string(), port)
        {
            launch_set.insert(origin);
        }
        if let Some(origin) = format_https_origin(&format!("{node}.local"), port) {
            launch_set.insert(origin.clone());
            local_name = Some(origin);
        }
    }

    if tls_pins.is_empty() {
        tls_pins.push("webpki".to_owned());
    }
    let mut api_list = ordered_api_origins(
        alone,
        &companion_origins,
        public_origin.as_deref(),
        &derived,
        &launch_set,
        local_name.as_deref(),
        id_named.as_deref(),
    );
    if api_list.is_empty() {
        let scheme = if cfg.api.tls.is_some() {
            "https"
        } else {
            "http"
        };
        let host = if cfg.api.listen.ip().is_unspecified() {
            node.to_owned()
        } else {
            cfg.api.listen.ip().to_string()
        };
        api_list.push(format!("{scheme}://{host}:{port}"));
    }

    let launch_origins: Vec<String> = launch_set.into_iter().take(MAX_LAUNCH_ORIGINS).collect();
    (api_list, tls_pins, launch_origins)
}

/// REQ: API-906 (issue 559) - whether no other full member is registered with this node's cluster.
fn is_alone(src: &Sources) -> bool {
    src.cluster.as_deref().is_none_or(|c| {
        let own = c.identity.meta.node_id.as_str();
        !c.identity
            .registry()
            .iter()
            .any(|n| n.node_id != own && !n.witness && !n.ephemeral)
    })
}

/// Builds this node's own [`NodeKeySnapshot`] without its keys, which need the secrets store.
fn local_snapshot_without_keys(src: &Sources) -> NodeKeySnapshot {
    let node = node_name_of(src);
    let cfg = src.config.load();
    let (api, tls_pins, launch_origins) = local_launch_origins(&cfg, &node, is_alone(src));
    NodeKeySnapshot {
        node,
        keys: Vec::new(),
        api,
        tls_pins,
        launch_origins,
        label: effective_node_label(&cfg),
        tokens: src.auth.get().and_then(|a| a.companion_token_ids().ok()),
        primary: src
            .cluster
            .as_deref()
            .is_none_or(wrendns_cluster::net::Cluster::is_primary),
        declared: declared_origins(&cfg),
        public: public_origin_of(&cfg),
    }
}

/// Builds this node's own [`NodeKeySnapshot`] (public JWKs, API endpoints, TLS pins, and HTTPS
/// shell origins).
pub(crate) fn local_node_snapshot(src: &Sources, now: u64) -> Result<NodeKeySnapshot, Problem> {
    let state = src
        .auth
        .get()
        .map(|a| a.state().clone())
        .ok_or_else(|| Problem::unavailable("state store is not ready"))?;
    let mut snap = local_snapshot_without_keys(src);
    snap.keys = src
        .companions
        .keys
        .public_jwks(&state, &src.secrets, &snap.node, now)?;
    Ok(snap)
}

/// REQ: API-906 (issue #558) - for each companion with a token, the members that don't hold the
/// current one: the primary's, or while the primary has none the one that some member has. A member
/// that doesn't say (an older build) isn't listed.
fn token_missing(snapshots: &[NodeKeySnapshot]) -> BTreeMap<String, Vec<String>> {
    let mut current: BTreeMap<&str, &str> = BTreeMap::new();
    let (primary, others): (Vec<_>, Vec<_>) = snapshots.iter().partition(|s| s.primary);
    for (id, token) in primary
        .into_iter()
        .chain(others)
        .filter_map(|s| s.tokens.as_ref())
        .flatten()
    {
        current.entry(id).or_insert(token);
    }
    let mut out = BTreeMap::new();
    for (id, token) in current {
        let without: Vec<String> = snapshots
            .iter()
            .filter(|s| {
                let held = s.tokens.as_ref().map(|t| t.get(id).map(String::as_str));
                held.is_some_and(|h| h != Some(token))
            })
            .map(|s| s.label.clone().unwrap_or_else(|| s.node.clone()))
            .collect();
        if !without.is_empty() {
            out.insert(id.to_owned(), without);
        }
    }
    out
}

/// REQ: API-906 (#395) — returns diagnostic info for Settings → Companions: whether `public_url`
/// is set, each distinct console/shell origin with a bounded resolution check, and the computed
/// `frame_origins` for each registered companion. Does not require `SecretStore`.
pub(crate) async fn companion_origins_status(
    src: &Sources,
) -> Result<CompanionOriginsStatus, Problem> {
    let cfg = src.config.load_full();
    let mut snapshots = vec![local_snapshot_without_keys(src)];
    if let Ok(cluster_snaps) = cluster_key_snapshots(src).await {
        for snap in cluster_snaps {
            if !snapshots.iter().any(|s| s.node == snap.node) {
                snapshots.push(snap);
            }
        }
    }
    snapshots.sort_by(|a, b| a.node.cmp(&b.node));

    let public_url_set = cfg
        .api
        .public_url
        .as_deref()
        .is_some_and(|u| !u.trim().is_empty());

    let mut all_origins = BTreeSet::new();
    for s in &snapshots {
        for o in &s.launch_origins {
            all_origins.insert(o.clone());
        }
    }
    let hosts = crate::companions::HostsIndex::read_blocking(&cfg).await;
    let zones = crate::companions::ZoneIndex::read_blocking(&cfg).await;
    let mut console_origins = Vec::with_capacity(all_origins.len());
    for origin in all_origins {
        let host = origin_host(&origin);
        let resolves = if host.is_empty() {
            false
        } else if host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok()
            || !crate::companions::local_addresses(host, &cfg, "", &hosts, &zones).is_empty()
        {
            true
        } else {
            tokio::time::timeout(
                Duration::from_secs(2),
                crate::node_resolver::resolve_unstripped(host),
            )
            .await
            .ok()
            .and_then(Result::ok)
            .is_some_and(|addrs| !addrs.is_empty())
        };
        console_origins.push(CompanionOriginCheck { origin, resolves });
    }

    let mut frame_origins = BTreeMap::new();
    for c in cfg.companion.iter().filter(|c| !c.link) {
        let (frame, _, _) = assemble_origins_for_upstream(&snapshots, c.upstream.as_str());
        frame_origins.insert(c.id.to_string(), frame);
    }

    Ok(CompanionOriginsStatus {
        public_url_set,
        console_origins,
        frame_origins,
        token_missing: token_missing(&snapshots)
            .into_iter()
            .filter(|(id, _)| cfg.companion.iter().any(|c| c.id.as_str() == id))
            .collect(),
    })
}

/// Answers an incoming `companions.keys` cluster RPC with this node's public [`NodeKeySnapshot`].
pub(crate) fn handle_keys_rpc(src: &Sources) -> Result<Vec<u8>, String> {
    let snap = local_node_snapshot(src, now_secs()).map_err(|p| p.detail)?;
    serde_json::to_vec(&snap).map_err(|e| format!("encode companions.keys: {e}"))
}

/// Collects this node's [`NodeKeySnapshot`] plus reachable full cluster members' snapshots
/// (parallel bounded 2 s RPCs, never blocking DNS).
pub(crate) async fn cluster_key_snapshots(src: &Sources) -> Result<Vec<NodeKeySnapshot>, Problem> {
    let now = now_secs();
    let local = local_node_snapshot(src, now)?;
    let mut snapshots = vec![local];

    if let Some(cluster) = src.cluster.as_ref() {
        let own_id = cluster.identity.meta.node_id.clone();
        let registry = cluster.identity.registry();
        let peers: Vec<String> = cluster
            .members()
            .into_iter()
            .filter(|m| {
                m.node_id != own_id
                    && registry
                        .iter()
                        .find(|n| n.node_id == m.node_id)
                        .is_none_or(|n| !n.witness && !n.ephemeral)
            })
            .map(|m| m.node_id)
            .take(MAX_MEMBERS - 1)
            .collect();
        let mut set = tokio::task::JoinSet::new();
        for peer in peers {
            let c = std::sync::Arc::clone(cluster);
            set.spawn(async move {
                let res = c
                    .call(&peer, KIND_KEYS, Vec::new(), PEER_KEYS_TIMEOUT)
                    .await;
                res.ok()
                    .and_then(|bytes| serde_json::from_slice::<NodeKeySnapshot>(&bytes).ok())
            });
        }
        while let Some(joined) = set.join_next().await {
            if let Ok(Some(ans)) = joined
                && !snapshots.iter().any(|s| s.node == ans.node)
            {
                snapshots.push(ans);
            }
        }
    }

    snapshots.sort_by(|a, b| a.node.cmp(&b.node));
    snapshots.truncate(MAX_MEMBERS);
    Ok(snapshots)
}

fn assemble_origins_for_upstream(
    snapshots: &[NodeKeySnapshot],
    upstream: &str,
) -> (Vec<String>, Vec<String>, Vec<CompanionShellOrigins>) {
    let upstream_host = parse_upstream(upstream).map(|p| p.host).unwrap_or_default();
    let mut frame_set = BTreeSet::new();
    let mut launch_set = BTreeSet::new();
    let mut shells = Vec::with_capacity(snapshots.len());
    for snap in snapshots {
        let mut node_frame = Vec::new();
        let mut node_launch = Vec::new();
        for origin in &snap.launch_origins {
            let h = origin_host(origin);
            node_launch.push(origin.clone());
            launch_set.insert(origin.clone());
            if !upstream_host.is_empty()
                && !h.eq_ignore_ascii_case(&upstream_host)
                && same_site(h, &upstream_host)
            {
                node_frame.push(origin.clone());
                frame_set.insert(origin.clone());
            }
        }
        shells.push(CompanionShellOrigins {
            node: snap.node.clone(),
            frame: node_frame,
            launch: node_launch,
        });
    }
    (
        frame_set.into_iter().take(MAX_FRAME_ORIGINS).collect(),
        launch_set.into_iter().take(MAX_LAUNCH_ORIGINS).collect(),
        shells,
    )
}

fn build_keys_response(node: String, snapshots: &[NodeKeySnapshot], now: u64) -> CompanionKeys {
    let mut keys = Vec::new();
    let mut members = Vec::with_capacity(snapshots.len());
    for (snap, api) in snapshots.iter().zip(own_origins_first(snapshots)) {
        keys.extend(snap.keys.iter().take(MAX_KEYS_PER_MEMBER).cloned());
        members.push(CompanionMemberInfo {
            node: snap.node.clone(),
            api,
            tls_pins: snap
                .tls_pins
                .iter()
                .take(MAX_PINS_PER_MEMBER)
                .cloned()
                .collect(),
        });
    }
    CompanionKeys {
        schema: "wrendns.companion.keys/1".to_owned(),
        node,
        keys,
        members,
        time: rfc3339_utc(now),
    }
}

/// REQ: API-906, CLD-912 (T31.21, §7.14.2, §8.18) — pre-checks companion availability, live
/// platform entitlement (when `product` is declared), and `min_role` before consuming ticket rate
/// limits or step-up lockout attempts.
pub(crate) fn ticket_precheck(src: &Sources, id: &str, role: Role) -> Result<(), Problem> {
    ticket_precheck_at(src, id, role, now_secs())
}

/// REQ: API-906 (issue #555, ADR-1236) — a link takes no part in anything that needs a pairing: no
/// bundle, no ticket, no pass.
fn refuse_link(entry: &CompanionConfig) -> Result<(), Problem> {
    if !entry.link {
        return Ok(());
    }
    Err(Problem::new(
        Code::CompanionIsLink,
        format!(
            "companion `{}` is only a link: it has no pairing and no sign-in through WrenDNS",
            entry.id
        ),
    )
    .hint("Make it a full companion first, in Settings → Companions."))
}

pub(crate) fn ticket_precheck_at(
    src: &Sources,
    id: &str,
    role: Role,
    now: u64,
) -> Result<(), Problem> {
    let cfg = src.config.load();
    let Some(entry) = cfg
        .companion
        .iter()
        .find(|c| c.id.as_str() == id && c.enabled)
    else {
        return Err(Problem::new(
            Code::CompanionNotFound,
            format!("no enabled companion `{id}`"),
        ));
    };
    refuse_link(entry)?;
    if let Some(product) = &entry.product {
        check_product_entitlement(src, id, product.as_str(), now)?;
    }
    let min = match entry.min_role.as_str() {
        "admin" => Role::Admin,
        "operator" => Role::Operator,
        _ => Role::Viewer,
    };
    if role < min {
        return Err(Problem::new(
            Code::BelowMinRole,
            format!(
                "companion `{id}` requires at least the {} role; you have {}",
                min.as_str(),
                role.as_str()
            ),
        ));
    }
    Ok(())
}

/// REQ: API-906, CLD-912 (T31.21, §7.14.2, §8.18) — enforces live platform entitlement on
/// `POST /api/v1/companions/self/introspect` for licensed companions (unlicensed entries pass).
pub(crate) fn introspect_precheck(src: &Sources, companion_id: &str) -> Result<(), Problem> {
    introspect_precheck_at(src, companion_id, now_secs())
}

pub(crate) fn introspect_precheck_at(
    src: &Sources,
    companion_id: &str,
    now: u64,
) -> Result<(), Problem> {
    let cfg = src.config.load();
    let Some(entry) = cfg
        .companion
        .iter()
        .find(|c| c.id.as_str() == companion_id && !c.link)
    else {
        return Err(Problem::new(
            Code::CompanionRemoved,
            format!("companion `{companion_id}` is no longer registered"),
        ));
    };
    if let Some(product) = &entry.product {
        check_product_entitlement(src, companion_id, product.as_str(), now)?;
    }
    Ok(())
}

/// REQ: API-906 (T31.21, §7.14.4) — mints and signs a 60-second compact `EdDSA` JWS handoff ticket.
pub(crate) fn sign_ticket(
    src: &Sources,
    input: CompanionTicketSignInput,
) -> Result<CompanionTicketAnswer, Problem> {
    ticket_precheck_at(src, &input.companion_id, input.role, input.now)?;
    let cfg = src.config.load_full();
    let entry = cfg
        .companion
        .iter()
        .find(|c| c.id.as_str() == input.companion_id && c.enabled)
        .ok_or_else(|| {
            Problem::new(
                Code::CompanionNotFound,
                format!("no enabled companion `{}`", input.companion_id),
            )
        })?
        .clone();
    let state = src
        .auth
        .get()
        .map(|a| a.state().clone())
        .ok_or_else(|| Problem::unavailable("state store is not ready"))?;
    let registry_id = ensure_registry_id(src)?;
    let node = node_name_of(src);
    let tenant = tenant_for_companion(src, &entry);
    let sid = companion_sid(&registry_id, &input.companion_id, &input.session_id_hash);
    let jti = random_b64url_16()?;
    let release_name = entry.claims.iter().any(|c| c.as_str() == "name");
    let release_email = entry.claims.iter().any(|c| c.as_str() == "email");
    let email = if release_email && input.username.contains('@') {
        Some(input.username.clone())
    } else {
        None
    };
    let expires_at = input.now.saturating_add(TICKET_TTL_SECS);
    let claims = TicketClaims {
        iss: format!("wrendns:reg:{registry_id}"),
        aud: format!("wrendns-companion:{}", input.companion_id),
        node,
        via: "lan".to_owned(),
        kind: "user".to_owned(),
        tenant,
        sub: format!("user:{}", input.user_id),
        name: release_name.then_some(input.username),
        email,
        role: input.role.as_str().to_owned(),
        perms: input.perms,
        amr: input.amr,
        auth_time: input.auth_time,
        sid: sid.clone(),
        session_exp: input.session_exp,
        purpose: input.purpose,
        step_up_at: input.step_up_at,
        step_up_amr: input.step_up_amr,
        step_up_action: input.step_up_action,
        nonce: input.nonce,
        iat: input.now,
        exp: expires_at,
        jti,
    };
    let ticket =
        src.companions
            .keys
            .sign_compact_ticket(&state, &src.secrets, &claims, input.now)?;
    Ok(CompanionTicketAnswer {
        ticket,
        sid,
        expires_at,
        session_exp: input.session_exp,
    })
}

/// REQ: API-906 (T31.21, §7.14.2) — builds `GET /api/v1/companions/self` for `companion_id`.
pub(crate) async fn build_self(
    src: &Sources,
    companion_id: &str,
) -> Result<CompanionSelf, Problem> {
    let cfg = src.config.load_full();
    let entry: CompanionConfig = cfg
        .companion
        .iter()
        .find(|c| c.id.as_str() == companion_id && !c.link)
        .ok_or_else(|| {
            Problem::new(
                Code::CompanionRemoved,
                format!("companion `{companion_id}` is no longer registered"),
            )
        })?
        .clone();
    let registry_id = ensure_registry_id(src)?;
    let node = node_name_of(src);
    let linked = cloud_tenant_of(src).is_some();
    let snapshots = cluster_key_snapshots(src).await?;
    let (frame_origins, launch_origins, shells) =
        assemble_origins_for_upstream(&snapshots, entry.upstream.as_str());
    let record = match entry.record {
        CompanionRecord::Managed => "managed",
        CompanionRecord::Own => "own",
    };
    Ok(CompanionSelf {
        schema: "wrendns.companion.self/1".to_owned(),
        contract: 1,
        companion_id: entry.id.to_string(),
        label: entry.label.to_string(),
        issuer: format!("wrendns:reg:{registry_id}"),
        node,
        enabled: entry.enabled,
        upstream: entry.upstream.to_string(),
        record: record.to_owned(),
        min_role: entry.min_role.as_str().to_owned(),
        claims: entry.claims.iter().map(|s| s.as_str().to_owned()).collect(),
        scopes: entry.scopes.iter().map(|s| s.as_str().to_owned()).collect(),
        product: entry.product.as_ref().map(|p| p.as_str().to_owned()),
        linked,
        frame_origins,
        launch_origins,
        shells,
        time: rfc3339_utc(now_secs()),
        // REQ: API-920
        node_facts: crate::node_facts::entry(src, companion_id)
            .is_some_and(|c| crate::node_facts::allowed(src, &c)),
        // REQ: API-921
        edge_facts: crate::edge_facts::entry(src, companion_id)
            .is_some_and(|c| crate::edge_facts::allowed(src, &c)),
    })
}

/// REQ: API-906 (T31.21, §7.14.5) — builds `GET /api/v1/companions/self/keys`.
pub(crate) async fn build_keys(src: &Sources) -> Result<CompanionKeys, Problem> {
    let node = node_name_of(src);
    let snapshots = cluster_key_snapshots(src).await?;
    Ok(build_keys_response(node, &snapshots, now_secs()))
}

/// REQ: API-906, CLD-912 (T31.21, T36.18, ADR-1121 point 17, §7.14.2, §7.14.13, §8.18) — builds
/// `GET /api/v1/companions/self/entitlement` from `PlatformService::evaluate_entitlement`.
pub(crate) fn build_self_entitlement(
    src: &Sources,
    companion_id: &str,
) -> Result<CompanionEntitlementAnswer, Problem> {
    build_self_entitlement_at(src, companion_id, now_secs())
}

pub(crate) fn build_self_entitlement_at(
    src: &Sources,
    companion_id: &str,
    now: u64,
) -> Result<CompanionEntitlementAnswer, Problem> {
    let cfg = src.config.load();
    let Some(entry) = cfg
        .companion
        .iter()
        .find(|c| c.id.as_str() == companion_id && !c.link)
    else {
        return Err(Problem::new(
            Code::CompanionRemoved,
            format!("companion `{companion_id}` is no longer registered"),
        ));
    };
    let Some(product) = entry.product.as_ref() else {
        return Err(Problem::new(
            Code::NotInVersion1,
            format!("companion `{companion_id}` does not declare a licensed product entitlement"),
        )
        .hint("Unlicensed companions work without a WrenDNS Cloud entitlement."));
    };
    let (status, bundle_bytes) = evaluate_product_entitlement(src, product.as_str(), now);
    // REQ: CLD-912 (ADR-1249 point 17) — a held statement is handed over also when it gives no
    // licence, so that the companion does not go on with an older one. Tickets stay refused.
    if matches!(
        status,
        EntitlementStatus::NeedsCloudLink | EntitlementStatus::NotLicensed
    ) {
        return Err(entitlement_refusal_problem(
            companion_id,
            product.as_str(),
            &status,
        ));
    }
    let raw_bytes = bundle_bytes.ok_or_else(|| {
        Problem::new(
            Code::CompanionNotLicensed,
            format!(
                "no verified entitlement bundle available for companion `{companion_id}` (product `{product}`)"
            ),
        )
    })?;
    let mut bundle_val: serde_json::Value = serde_json::from_slice(&raw_bytes)
        .map_err(|e| Problem::internal(format!("decode companion entitlement bundle: {e}")))?;
    let signed = bundle_val
        .get_mut("signed")
        .map(serde_json::Value::take)
        .ok_or_else(|| Problem::internal("entitlement bundle missing signed envelope"))?;
    let payload = bundle_val
        .get("payload")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| Problem::internal("entitlement bundle missing payload"))?
        .to_owned();
    let statement_val = bundle_val
        .get_mut("statement")
        .map(serde_json::Value::take)
        .ok_or_else(|| Problem::internal("entitlement bundle missing statement"))?;
    let statement: CompanionEntitlementStatement = serde_json::from_value(statement_val)
        .map_err(|e| Problem::internal(format!("decode companion entitlement statement: {e}")))?;
    let cluster = bundle_val
        .get("cluster")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let manifest = bundle_val
        .get_mut("manifest")
        .map(serde_json::Value::take)
        .filter(|v| !v.is_null());
    let timestamp = bundle_val.get_mut("timestamp").map(serde_json::Value::take);
    Ok(CompanionEntitlementAnswer {
        schema: "wrendns.companion.entitlement/1".to_owned(),
        status: crate::cloud::platform::entitlement_state_str(&status).to_owned(),
        days_left: status.days_left(),
        signed,
        payload,
        statement,
        cluster,
        manifest,
        timestamp,
    })
}

/// REQ: API-906 (T31.21, §8.5) — rotates this node's Ed25519 key on demand and returns updated JWKS.
pub(crate) async fn rotate_keys(src: &Sources) -> Result<CompanionKeys, Problem> {
    let state = src
        .auth
        .get()
        .map(|a| a.state().clone())
        .ok_or_else(|| Problem::unavailable("state store is not ready"))?;
    let node = node_name_of(src);
    let now = now_secs();
    let _ = src
        .companions
        .keys
        .rotate_now(&state, &src.secrets, &node, now)?;
    let cfg = src.config.load_full();
    let member_ips = crate::companions::member_ips_of(src);
    src.companions.send_revoke_hints(&cfg, &member_ips);
    let snapshots = cluster_key_snapshots(src).await?;
    Ok(build_keys_response(node, &snapshots, now))
}

/// REQ: API-906, CLU-003 (issue #558) — `Ok` when a companion token stored on this node is one that
/// the whole cluster gets: a node on its own, or the primary while it publishes. An emergency primary
/// passes on the identities it inherited, never its own. The rule for every change of the tokens: a
/// new bundle, the pull of a rotated token, and the rotation after a removal.
pub(crate) fn tokens_kept_here(src: &Sources) -> Result<(), Problem> {
    use wrendns_cluster::node::Role;
    let Some(c) = src.cluster.as_deref() else {
        return Ok(());
    };
    match c.role().0 {
        Role::Primary if c.may_publish() => Ok(()),
        Role::Primary => Err(crate::federated::no_lease()),
        Role::Emergency => Err(Problem::unavailable(
            "this node is an emergency primary, which can't change companion tokens for the cluster; nothing was changed",
        )
        .hint("Try again when the cluster has its primary again.")),
        Role::Replica => Err(Problem::unavailable(
            "only the cluster's primary changes companion tokens, and this node isn't the primary; nothing was changed",
        )
        .hint("Do this on the primary. The Cluster page shows which node that is.")),
    }
}

/// REQ: API-906 (T31.21, §7.14.5) — issues/rotates a companion token (`wdt_…`) and builds its
/// version 1 pairing bundle (shown once). Only where [`tokens_kept_here`]; a replica's API passes the
/// request to the primary (`wrendns_api::auth::identity_forward`).
pub(crate) async fn issue_pairing_bundle(
    src: &Sources,
    companion_id: &str,
) -> Result<CompanionPairingBundle, Problem> {
    let cfg = src.config.load_full();
    let entry: CompanionConfig = cfg
        .companion
        .iter()
        .find(|c| c.id.as_str() == companion_id)
        .ok_or_else(|| {
            Problem::new(
                Code::CompanionNotFound,
                format!("no companion `{companion_id}`"),
            )
        })?
        .clone();
    refuse_link(&entry)?;
    let auth = src
        .auth
        .get()
        .ok_or_else(|| Problem::unavailable("authentication service is not ready"))?;
    tokens_kept_here(src)?;
    let now = now_secs();
    let registry_id = ensure_registry_id(src)?;
    let snapshots = cluster_key_snapshots(src).await?;
    // Asked again: the members' answers took a while.
    tokens_kept_here(src)?;
    if let Some(now) = src
        .config
        .load()
        .companion
        .iter()
        .find(|c| c.id == entry.id)
    {
        refuse_link(now)?;
    }
    let scopes: Vec<String> = entry.scopes.iter().map(|s| s.as_str().to_owned()).collect();
    let token =
        auth.issue_companion_token_with_enabled(companion_id, &scopes, entry.enabled, now)?;
    let (frame_origins, launch_origins, shells) =
        assemble_origins_for_upstream(&snapshots, entry.upstream.as_str());
    let keys_resp = build_keys_response(node_name_of(src), &snapshots, now);
    Ok(CompanionPairingBundle {
        schema: "wrendns.companion.pairing/1".to_owned(),
        contract: 1,
        companion_id: entry.id.to_string(),
        label: entry.label.to_string(),
        issuer: format!("wrendns:reg:{registry_id}"),
        token,
        upstream: entry.upstream.to_string(),
        members: keys_resp.members,
        jwks: CompanionJwks {
            keys: keys_resp.keys,
        },
        frame_origins,
        launch_origins,
        shells,
        created_at: rfc3339_utc(now),
        prefix_shape: Some(format!("/c/{}/p/{{pass}}/", entry.id)),
    })
}

/// REQ: API-906 (T31.21, §8.5) — called after a cluster member is removed: rotates every
/// registered companion's token (keeping the old token for a single 24h pull) and queues an empty
/// `POST /.well-known/wrendns-companion/v1/revoke` hint to every enabled companion.
///
/// Only where [`tokens_kept_here`]. An emergency primary can remove a node, and the cluster keeps that
/// removal; the rotation stays owed, and the next primary makes it up ([`rotate_owed`]).
pub(crate) fn on_member_removed(src: &Sources, node: &str) {
    rotate_for_removed(src, Some(node));
}

/// REQ: API-906 (§8.5, ADR-1234) — rotates the companion tokens for each node on the cluster's list of
/// removed ones that this wasn't done for: one that an emergency primary removed, or a removal that
/// was cut off before its rotation. The primary's publisher calls it when that list or the companions
/// change. Whether the list is settled. Blocking.
pub(crate) fn rotate_owed(src: &Sources) -> bool {
    rotate_for_removed(src, None)
}

fn rotate_for_removed(src: &Sources, just: Option<&str>) -> bool {
    let (Ok(()), Some(auth), Some(cluster)) = (
        tokens_kept_here(src),
        src.auth.get(),
        src.cluster.as_deref(),
    ) else {
        return false;
    };
    // Also without a companion: one that is paired later must find the earlier removals on record, or a
    // removal that is owed then would pass for an old one.
    let cfg = src.config.load_full();
    let policies = token_policies(&cfg);
    let removed = cluster.identity.removed();
    match auth.rotate_companion_tokens_for_removed(&policies, &removed, just, now_secs()) {
        Ok(rotated) => {
            if rotated {
                let member_ips = crate::companions::member_ips_of(src);
                src.companions.send_revoke_hints(&cfg, &member_ips);
            }
            true
        }
        Err(p) => {
            tracing::warn!(
                "the companion tokens can't be rotated after a node's removal: {}",
                p.detail
            );
            false
        }
    }
}

/// Each companion's enabled state and scopes, as the tokens follow them.
pub(crate) fn token_policies(
    cfg: &Config,
) -> BTreeMap<String, wrendns_api::auth::CompanionTokenPolicy> {
    cfg.companion
        .iter()
        .map(|c| {
            let policy = wrendns_api::auth::CompanionTokenPolicy {
                enabled: c.enabled,
                scopes: c.scopes.iter().map(|s| s.as_str().to_owned()).collect(),
                link: c.link,
            };
            (c.id.to_string(), policy)
        })
        .collect()
}
