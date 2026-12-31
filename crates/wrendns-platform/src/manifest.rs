// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-912 (ADR-1062 point 2) — offline root keys and the yearly signed key manifest.

use std::collections::HashSet;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::crypto::{
    decode_base64, decode_ed25519_public_key, decode_p256_public_key, sha256_hex,
    verify_ecdsa_p256, verify_ed25519,
};
use crate::error::PlatformError;
use crate::jcs::{
    MANIFEST_DOMAIN, canonical_json, canonical_json_of, domain_input, parse_strict_ijson,
};

/// Canonical key ID for the primary offline root key (`root_a`).
pub const ROOT_A_KEY_ID: &str = "root-a";

/// Canonical key ID for the backup offline root key (`root_b`).
pub const ROOT_B_KEY_ID: &str = "root-b";

/// Maximum keys permitted in a single manifest (bounds untrusted input).
pub const MAX_MANIFEST_KEYS: usize = 256;

/// Maximum revocation entries permitted in a single manifest (bounds untrusted input).
pub const MAX_REVOKED_KEYS: usize = 4_096;

/// Placeholder for the owner's offline root ceremony keys (`ADR-1062` point 2, T36.18).
///
/// Kept `None` until the owner runs the offline Ed25519 root ceremony and pins the two public
/// keys here beside `RELEASE_KEY`. No production private keys are ever generated or committed
/// in this repository.
pub const RELEASE_ROOT_KEYS: Option<RootKeys> = None;

/// Which pinned offline root key signed a verified manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootSlot {
    RootA,
    RootB,
}

/// Two pinned offline Ed25519 root public keys (`ADR-1062` point 2). Either key may sign a
/// key manifest so the owner can rotate keys or lose one root without reinstalling nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootKeys {
    pub root_a: [u8; 32],
    pub root_b: [u8; 32],
}

impl RootKeys {
    /// Constructs a pinned root key pair from raw 32-byte Ed25519 public keys.
    pub const fn from_raw(root_a: [u8; 32], root_b: [u8; 32]) -> Self {
        Self { root_a, root_b }
    }

    /// Returns the lowercase SHA-256 hex fingerprint of a raw 32-byte root public key.
    pub fn fingerprint(raw_key: &[u8; 32]) -> String {
        sha256_hex(raw_key)
    }

    /// Verifies `signature` over `message` under the pinned root key identified by `key_id`.
    ///
    /// Accepts either the canonical slot name (`"root-a"` / `"root-b"`) or the full lowercase
    /// SHA-256 hex fingerprint of the matching root public key. Any other `key_id` is refused.
    pub fn verify(
        &self,
        key_id: &str,
        message: &[u8],
        signature: &[u8],
    ) -> Result<RootSlot, PlatformError> {
        let (slot, pubkey) = if key_id == ROOT_A_KEY_ID || key_id == Self::fingerprint(&self.root_a)
        {
            (RootSlot::RootA, &self.root_a)
        } else if key_id == ROOT_B_KEY_ID || key_id == Self::fingerprint(&self.root_b) {
            (RootSlot::RootB, &self.root_b)
        } else {
            return Err(PlatformError::UnknownRootKey {
                key_id: key_id.to_owned(),
            });
        };

        verify_ed25519(pubkey, message, signature)?;
        Ok(slot)
    }
}

/// Cryptographic signature algorithm of a delegated platform key (`ADR-1062` point 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyAlgorithm {
    #[serde(rename = "ed25519")]
    Ed25519,
    #[serde(rename = "ecdsa_p256")]
    EcdsaP256,
}

/// Purpose scope delegated to a key in the platform key manifest (`ADR-1062` point 2,
/// `ADR-1121` point 17).
///
/// Unknown future scopes are preserved as [`PlatformScope::Unknown`] so nodes can parse and
/// verify newer manifests without failing forward-compatible signature checks; unknown scopes
/// never authorize any known role.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PlatformScope {
    /// Release binaries (`SHA256SUMS` and `releases.json`, `ADR-1034`).
    Release,
    /// Owner hardware update key required in addition to `Release` for managed updates (`ADR-1066`).
    ReleaseAuto,
    /// Shared catalog class map (`ADR-1060`, `ADR-1062` point 3).
    ClassMap,
    /// Platform-signed blocklists (`ADR-1062` point 3; never allow sources).
    Lists,
    /// Hourly freshness timestamp statements (`ADR-1062` point 2).
    Timestamp,
    /// Licensed companion entitlements (`API-906`, `ADR-1121` point 17).
    Entitlement,
    /// Forward-compatible unknown scope preserved verbatim for JCS round-tripping.
    Unknown(String),
}

impl PlatformScope {
    /// Canonical wire string for this scope.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Release => "release",
            Self::ReleaseAuto => "release_auto",
            Self::ClassMap => "class_map",
            Self::Lists => "lists",
            Self::Timestamp => "timestamp",
            Self::Entitlement => "entitlement",
            Self::Unknown(other) => other.as_str(),
        }
    }

    fn from_wire(s: String) -> Result<Self, &'static str> {
        if s.is_empty() {
            return Err("platform scope must not be empty");
        }
        Ok(match s.as_str() {
            "release" => Self::Release,
            "release_auto" => Self::ReleaseAuto,
            "class_map" => Self::ClassMap,
            "lists" => Self::Lists,
            "timestamp" => Self::Timestamp,
            "entitlement" => Self::Entitlement,
            _ => Self::Unknown(s),
        })
    }
}

impl fmt::Display for PlatformScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for PlatformScope {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for PlatformScope {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::from_wire(raw).map_err(serde::de::Error::custom)
    }
}

/// A delegated key entry in [`KeyManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestKey {
    pub id: String,
    pub alg: KeyAlgorithm,
    /// Base64/Base64url-encoded public key (raw bytes or ASN.1 DER SPKI).
    pub public: String,
    pub scopes: Vec<PlatformScope>,
    pub not_before: u64,
    pub not_after: u64,
}

impl ManifestKey {
    /// Validates that `public` decodes cleanly for `self.alg`.
    pub fn validate_public_key(&self) -> Result<(), PlatformError> {
        let bytes = decode_base64(&self.public)?;
        match self.alg {
            KeyAlgorithm::Ed25519 => {
                decode_ed25519_public_key(&bytes)?;
            }
            KeyAlgorithm::EcdsaP256 => {
                decode_p256_public_key(&bytes)?;
            }
        }
        Ok(())
    }

    /// Verifies a base64-encoded signature over `message` using this key's algorithm and material.
    pub fn verify_signature(
        &self,
        message: &[u8],
        signature_b64: &str,
    ) -> Result<(), PlatformError> {
        let key_bytes = decode_base64(&self.public)?;
        let sig_bytes = decode_base64(signature_b64)?;
        match self.alg {
            KeyAlgorithm::Ed25519 => {
                let raw = decode_ed25519_public_key(&key_bytes)?;
                verify_ed25519(&raw, message, &sig_bytes)
            }
            KeyAlgorithm::EcdsaP256 => {
                let raw = decode_p256_public_key(&key_bytes)?;
                verify_ecdsa_p256(&raw, message, &sig_bytes)
            }
        }
    }
}

/// A revoked key record in [`KeyManifest`] (`ADR-1062` point 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokedKey {
    pub id: String,
    /// Unix timestamp (seconds) from which signatures made by `id` are considered compromised.
    pub compromised_after: u64,
}

/// The offline-root-signed yearly key manifest (`ADR-1062` point 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyManifest {
    pub seq: u64,
    pub issued: u64,
    pub expires: u64,
    pub keys: Vec<ManifestKey>,
    pub revoked: Vec<RevokedKey>,
}

/// Envelope pairing a [`KeyManifest`] with its offline root key ID and Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedManifest {
    pub manifest: KeyManifest,
    pub key_id: String,
    pub signature: String,
}

/// Health status reported for the held platform key manifest (`ADR-1062` point 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestHealth {
    /// No manifest has been verified yet.
    Missing,
    /// Held manifest is within its validity window.
    Valid { seq: u64, expires: u64 },
    /// Held manifest has expired (`platform_keys_expired`, degraded).
    Expired { seq: u64, expires: u64 },
}

impl ManifestHealth {
    /// Returns the degraded health reason string when the manifest is expired (`ADR-1062` point 2).
    pub const fn health_reason(self) -> Option<&'static str> {
        match self {
            Self::Expired { .. } => Some("platform_keys_expired"),
            Self::Missing | Self::Valid { .. } => None,
        }
    }
}

/// A held signed object as far as the clock goes: its signing key and its signed time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedTime<'a> {
    pub key_id: &'a str,
    pub issued: u64,
}

impl KeyManifest {
    /// REQ: CLD-912 (ADR-1249 point 12) — whether this manifest drops an object that the key
    /// `key_id` signed at `issued`: at or after the revocation's `compromised_after`.
    pub fn drops(&self, key_id: &str, issued: u64) -> bool {
        self.revoked
            .iter()
            .any(|r| r.id == key_id && issued >= r.compromised_after)
    }
}

/// Stateful verifier and store for the node's highest-sequence platform [`KeyManifest`].
#[derive(Debug, Clone)]
pub struct ManifestStore {
    roots: RootKeys,
    current: Option<SignedManifest>,
}

impl ManifestStore {
    /// Creates an empty store pinned to `roots`.
    pub const fn new(roots: RootKeys) -> Self {
        Self {
            roots,
            current: None,
        }
    }

    /// Returns the currently held verified [`KeyManifest`], if any.
    pub fn current(&self) -> Option<&KeyManifest> {
        self.current.as_ref().map(|s| &s.manifest)
    }

    /// Returns the currently held [`SignedManifest`] verbatim (for forwarding to companions).
    pub fn current_signed(&self) -> Option<&SignedManifest> {
        self.current.as_ref()
    }

    /// Returns the sequence number of the held manifest, if any.
    pub fn current_seq(&self) -> Option<u64> {
        self.current().map(|m| m.seq)
    }

    /// Returns `true` when a manifest is held and its `expires` timestamp has passed (`now >= expires`).
    pub fn is_expired(&self, now: u64) -> bool {
        self.current().is_some_and(|m| now >= m.expires)
    }

    /// Evaluates manifest health at `now`, surfacing `platform_keys_expired` when expired.
    pub fn health(&self, now: u64) -> ManifestHealth {
        match self.current() {
            None => ManifestHealth::Missing,
            Some(m) if now >= m.expires => ManifestHealth::Expired {
                seq: m.seq,
                expires: m.expires,
            },
            Some(m) => ManifestHealth::Valid {
                seq: m.seq,
                expires: m.expires,
            },
        }
    }

    /// Returns the `compromised_after` timestamp if `key_id` is listed in `revoked`.
    pub fn revoked_after(&self, key_id: &str) -> Option<u64> {
        self.current()?
            .revoked
            .iter()
            .find(|r| r.id == key_id)
            .map(|r| r.compromised_after)
    }

    /// Verifies and adopts a [`SignedManifest`] from strict I-JSON bytes.
    pub fn apply_json(&mut self, raw_json: &[u8], now: u64) -> Result<RootSlot, PlatformError> {
        let value = parse_strict_ijson(raw_json)?;
        let raw_manifest = value
            .as_object()
            .and_then(|obj| obj.get("manifest"))
            .ok_or_else(|| {
                PlatformError::InvalidManifestStructure("missing 'manifest' object".to_owned())
            })?;
        let canonical = canonical_json(raw_manifest)?;
        let signed: SignedManifest = serde_json::from_value(value)
            .map_err(|e| PlatformError::InvalidManifestStructure(e.to_string()))?;
        self.apply_with_canonical(signed, &canonical, now, &[])
    }

    /// REQ: CLD-912 (ADR-1249 points 9 and 13) — [`ManifestStore::apply_json`] for a caller that
    /// holds signed objects. The manifest's end is judged by the latest of `clock`, the held
    /// manifest's `issued` and the signed times in `held`, without those that the new manifest
    /// itself drops. A refused manifest drops nothing.
    pub fn apply_json_judged(
        &mut self,
        raw_json: &[u8],
        clock: u64,
        held: &[SignedTime<'_>],
    ) -> Result<RootSlot, PlatformError> {
        let value = parse_strict_ijson(raw_json)?;
        let raw_manifest = value
            .as_object()
            .and_then(|obj| obj.get("manifest"))
            .ok_or_else(|| {
                PlatformError::InvalidManifestStructure("missing 'manifest' object".to_owned())
            })?;
        let canonical = canonical_json(raw_manifest)?;
        let signed: SignedManifest = serde_json::from_value(value)
            .map_err(|e| PlatformError::InvalidManifestStructure(e.to_string()))?;
        self.apply_with_canonical(signed, &canonical, clock, held)
    }

    /// Verifies and adopts a typed [`SignedManifest`].
    pub fn apply(&mut self, signed: SignedManifest, now: u64) -> Result<RootSlot, PlatformError> {
        let canonical = canonical_json_of(&signed.manifest)?;
        self.apply_with_canonical(signed, &canonical, now, &[])
    }

    fn apply_with_canonical(
        &mut self,
        signed: SignedManifest,
        canonical_manifest: &[u8],
        clock: u64,
        held: &[SignedTime<'_>],
    ) -> Result<RootSlot, PlatformError> {
        // 1. Verify offline root signature over `wrendns-manifest-v1 || 0x00 || JCS(manifest)`.
        let sig_bytes = decode_base64(&signed.signature)?;
        let signing_input = domain_input(MANIFEST_DOMAIN, canonical_manifest);
        let root_slot = self
            .roots
            .verify(&signed.key_id, &signing_input, &sig_bytes)?;

        let manifest = &signed.manifest;

        // 2. Enforce strictly monotonic sequence numbers (refuse equal or older seq).
        if let Some(cur) = self.current()
            && manifest.seq <= cur.seq
        {
            return Err(PlatformError::ManifestRollback {
                current_seq: cur.seq,
                incoming_seq: manifest.seq,
            });
        }

        // 3. Validate validity window and refuse already-expired manifests on arrival.
        if manifest.expires <= manifest.issued {
            return Err(PlatformError::InvalidValidityWindow {
                start: manifest.issued,
                end: manifest.expires,
            });
        }
        let now = held
            .iter()
            .filter(|object| !manifest.drops(object.key_id, object.issued))
            .map(|object| object.issued)
            .chain(self.current().map(|cur| cur.issued))
            .fold(clock, u64::max);
        if now >= manifest.expires {
            return Err(PlatformError::ManifestExpiredOnArrival {
                expires: manifest.expires,
                now,
            });
        }

        // 4. Validate internal manifest structure, uniqueness, and key encodings.
        validate_manifest_contents(manifest)?;

        self.current = Some(signed);
        Ok(root_slot)
    }

    /// Returns the number of currently active (non-revoked, within validity window) delegated keys.
    pub fn active_key_count(&self, now: u64) -> usize {
        let Some(manifest) = self.current() else {
            return 0;
        };
        manifest
            .keys
            .iter()
            .filter(|k| {
                self.revoked_after(&k.id).is_none() && now >= k.not_before && now < k.not_after
            })
            .count()
    }

    /// Re-verifies and restores a previously persisted [`SignedManifest`] from local state.
    ///
    /// Unlike [`ManifestStore::apply`], an already-expired manifest is retained so the node keeps
    /// raising `platform_keys_expired` and continues verifying release keys inside their own
    /// validity window across restarts (`ADR-1062` point 2). Root signature, structure, and
    /// monotonic sequence checks are always enforced.
    pub fn restore_signed(&mut self, signed: SignedManifest) -> Result<RootSlot, PlatformError> {
        let canonical = canonical_json_of(&signed.manifest)?;
        let sig_bytes = decode_base64(&signed.signature)?;
        let signing_input = domain_input(MANIFEST_DOMAIN, &canonical);
        let root_slot = self
            .roots
            .verify(&signed.key_id, &signing_input, &sig_bytes)?;

        let manifest = &signed.manifest;
        if let Some(cur) = self.current()
            && manifest.seq <= cur.seq
        {
            return Err(PlatformError::ManifestRollback {
                current_seq: cur.seq,
                incoming_seq: manifest.seq,
            });
        }
        if manifest.expires <= manifest.issued {
            return Err(PlatformError::InvalidValidityWindow {
                start: manifest.issued,
                end: manifest.expires,
            });
        }
        validate_manifest_contents(manifest)?;

        self.current = Some(signed);
        Ok(root_slot)
    }

    /// Verifies a previously persisted object's signature and authorized scope against a key
    /// present in the held manifest, without rejecting an expired manifest or a key whose
    /// `not_before` shifted in a later manifest (used only during local state restore so
    /// frozen/expired or revoked-grace objects survive restart with cryptographic verification).
    pub(crate) fn verify_persisted_with_scope(
        &self,
        key_id: &str,
        scope: &PlatformScope,
        domain: &str,
        canonical_payload: &[u8],
        signature_b64: &str,
    ) -> Result<&ManifestKey, PlatformError> {
        let manifest = self.current().ok_or(PlatformError::ManifestMissing)?;
        let key = manifest
            .keys
            .iter()
            .find(|k| k.id == key_id)
            .ok_or_else(|| PlatformError::UnknownSigningKey {
                key_id: key_id.to_owned(),
            })?;
        if !key.scopes.contains(scope) {
            return Err(PlatformError::ScopeNotAuthorized {
                key_id: key_id.to_owned(),
                scope: scope.to_string(),
            });
        }
        check_signature_form(key, scope, signature_b64)?;
        let message = domain_input(domain, canonical_payload);
        key.verify_signature(&message, signature_b64)?;
        Ok(key)
    }

    /// Looks up a delegated signing key authorized for `scope` at timestamp `now`.
    ///
    /// Under `ADR-1062` point 2:
    /// - If the held manifest has expired (`now >= manifest.expires`), new content/timestamp/
    ///   entitlement verification is refused (`ManifestExpired`), while release keys (`Release`
    ///   and `ReleaseAuto`) inside their own `[not_before, not_after]` window remain usable.
    /// - Revoked keys are always refused immediately regardless of scope.
    pub fn lookup_key(
        &self,
        key_id: &str,
        scope: &PlatformScope,
        now: u64,
    ) -> Result<&ManifestKey, PlatformError> {
        let manifest = self.current().ok_or(PlatformError::ManifestMissing)?;

        if now >= manifest.expires
            && !matches!(scope, PlatformScope::Release | PlatformScope::ReleaseAuto)
        {
            return Err(PlatformError::ManifestExpired {
                expires: manifest.expires,
                now,
            });
        }

        if let Some(compromised_after) = self.revoked_after(key_id) {
            return Err(PlatformError::KeyRevoked {
                key_id: key_id.to_owned(),
                compromised_after,
            });
        }

        let key = manifest
            .keys
            .iter()
            .find(|k| k.id == key_id)
            .ok_or_else(|| PlatformError::UnknownSigningKey {
                key_id: key_id.to_owned(),
            })?;

        if !key.scopes.contains(scope) {
            return Err(PlatformError::ScopeNotAuthorized {
                key_id: key_id.to_owned(),
                scope: scope.to_string(),
            });
        }

        if now < key.not_before {
            return Err(PlatformError::KeyNotYetValid {
                key_id: key_id.to_owned(),
                not_before: key.not_before,
                now,
            });
        }
        if now >= key.not_after {
            return Err(PlatformError::KeyExpired {
                key_id: key_id.to_owned(),
                not_after: key.not_after,
                now,
            });
        }

        Ok(key)
    }

    /// Looks up `key_id` for `scope` at `now` and verifies `signature_b64` over
    /// `domain || 0x00 || canonical_payload`.
    pub fn verify_with_scope(
        &self,
        key_id: &str,
        scope: &PlatformScope,
        domain: &str,
        canonical_payload: &[u8],
        signature_b64: &str,
        now: u64,
    ) -> Result<&ManifestKey, PlatformError> {
        let key = self.lookup_key(key_id, scope, now)?;
        check_signature_form(key, scope, signature_b64)?;
        let message = domain_input(domain, canonical_payload);
        key.verify_signature(&message, signature_b64)?;
        Ok(key)
    }
}

/// REQ: CLD-912 (`spec/14` §6.9, contract §14.1) — a statement and a timestamp signed with P-256
/// have the 64 bytes r and s, never DER.
fn check_signature_form(
    key: &ManifestKey,
    scope: &PlatformScope,
    signature_b64: &str,
) -> Result<(), PlatformError> {
    if key.alg == KeyAlgorithm::EcdsaP256
        && matches!(scope, PlatformScope::Entitlement | PlatformScope::Timestamp)
        && decode_base64(signature_b64)?.len() != 64
    {
        return Err(PlatformError::InvalidSignatureEncoding(
            "a statement or timestamp has a 64-byte signature (r, s), not DER".to_owned(),
        ));
    }
    Ok(())
}

fn validate_manifest_contents(manifest: &KeyManifest) -> Result<(), PlatformError> {
    if manifest.keys.len() > MAX_MANIFEST_KEYS {
        return Err(PlatformError::InvalidManifestStructure(format!(
            "manifest has {} keys, exceeding limit of {MAX_MANIFEST_KEYS}",
            manifest.keys.len()
        )));
    }
    if manifest.revoked.len() > MAX_REVOKED_KEYS {
        return Err(PlatformError::InvalidManifestStructure(format!(
            "manifest has {} revocations, exceeding limit of {MAX_REVOKED_KEYS}",
            manifest.revoked.len()
        )));
    }

    let mut seen_keys = HashSet::with_capacity(manifest.keys.len());
    for key in &manifest.keys {
        if key.id.is_empty() {
            return Err(PlatformError::InvalidManifestStructure(
                "manifest key id must not be empty".to_owned(),
            ));
        }
        if !seen_keys.insert(key.id.as_str()) {
            return Err(PlatformError::InvalidManifestStructure(format!(
                "duplicate manifest key id '{}'",
                key.id
            )));
        }
        if key.scopes.is_empty() {
            return Err(PlatformError::InvalidManifestStructure(format!(
                "manifest key '{}' has no scopes",
                key.id
            )));
        }
        if key.not_after <= key.not_before {
            return Err(PlatformError::InvalidValidityWindow {
                start: key.not_before,
                end: key.not_after,
            });
        }
        key.validate_public_key()?;
    }

    let mut seen_revoked = HashSet::with_capacity(manifest.revoked.len());
    for rev in &manifest.revoked {
        if rev.id.is_empty() {
            return Err(PlatformError::InvalidManifestStructure(
                "revoked key id must not be empty".to_owned(),
            ));
        }
        if !seen_revoked.insert(rev.id.as_str()) {
            return Err(PlatformError::InvalidManifestStructure(format!(
                "duplicate revoked key id '{}'",
                rev.id
            )));
        }
    }

    Ok(())
}
