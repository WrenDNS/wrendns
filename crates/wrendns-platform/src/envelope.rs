// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-912 (ADR-1062 point 3) — platform content envelopes, freeze rule, revocation
//! rollback (`compromised_after`), node-enforced scope rules, protected-parent denylist, and
//! 72-hour pattern growth hold.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::crypto::{ct_eq_32, decode_sha256_hex, sha256};
use crate::error::PlatformError;
use crate::jcs::{CONTENT_DOMAIN, canonical_json, canonical_json_of, parse_strict_ijson};
use crate::manifest::{ManifestStore, PlatformScope};

/// Maximum historical verified versions retained per `(scope, stream)` so revocation rollback
/// can fall back to the newest unaffected version without unbounded memory growth.
pub const MAX_STREAM_HISTORY: usize = 16;

/// Maximum stream name length in bytes.
pub const MAX_STREAM_NAME_LEN: usize = 128;

/// Maximum patterns allowed in a class map (`ADR-1060`, `docs/design/shadow-ai.md`).
pub const MAX_CLASS_MAP_PATTERNS: usize = 12_000;

/// Maximum distinct classes allowed in a class map (`ADR-1060`, `docs/design/shadow-ai.md`).
pub const MAX_CLASS_MAP_CLASSES: usize = 2_000;

/// Maximum added patterns applied immediately without a 72-hour hold (`ADR-1062` point 3).
pub const MAX_UNHELD_PATTERN_GROWTH: usize = 1_000;

/// Hold duration (72 hours) applied when a new version adds more than
/// [`MAX_UNHELD_PATTERN_GROWTH`] patterns (`ADR-1062` point 3).
pub const PATTERN_HOLD_DURATION_SECS: u64 = 72 * 3_600;

/// Multi-label public suffixes and private PSL hosting suffixes refused even as exact rules.
/// Generic public/hosting infrastructure data only.
pub const PUBLIC_SUFFIX_DENYLIST: &[&str] = &[
    // Common multi-label public suffixes
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.jp",
    "ne.jp",
    "or.jp",
    "com.br",
    "com.cn",
    "com.mx",
    "co.nz",
    "co.za",
    "co.kr",
    "co.in",
    // Private PSL multi-tenant hosting suffixes
    "github.io",
    "githubusercontent.com",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "appspot.com",
    "web.app",
    "firebaseapp.com",
    "fly.dev",
    "onrender.com",
    "r2.dev",
    "azurewebsites.net",
    "azurestaticapps.net",
    "cloudapp.azure.com",
    "s3.amazonaws.com",
    "execute-api.amazonaws.com",
    "blob.core.windows.net",
];

/// Generic TLDs, shared infrastructure domains, CDNs, cloud fronts, and protected parent
/// families (`ADR-1062` point 3). A class map placing a subtree rule at or above any entry in
/// this list (or on any single-label TLD) is refused on the node.
pub const PROTECTED_PARENT_DENYLIST: &[&str] = &[
    // Common TLDs (all single-label names are also rejected unconditionally)
    "com",
    "net",
    "org",
    "io",
    "gov",
    "edu",
    "mil",
    "int",
    "co",
    "uk",
    "de",
    "fr",
    "jp",
    "cn",
    "au",
    "ca",
    "nl",
    "eu",
    "dev",
    "app",
    "cloud",
    "xyz",
    "info",
    "biz",
    "me",
    "tv",
    "cc",
    "gg",
    "sh",
    "us",
    "in",
    "br",
    "ch",
    "se",
    "no",
    "fi",
    "es",
    "it",
    "pl",
    "kr",
    "sg",
    "hk",
    "tw",
    "nz",
    "za",
    "mx",
    // Multi-label public suffixes
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.jp",
    "ne.jp",
    "or.jp",
    "com.br",
    "com.cn",
    "com.mx",
    "co.nz",
    "co.za",
    "co.kr",
    "co.in",
    // Private PSL & multi-tenant hosting suffixes
    "github.io",
    "githubusercontent.com",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "appspot.com",
    "web.app",
    "firebaseapp.com",
    "fly.dev",
    "render.com",
    "onrender.com",
    "railway.app",
    "r2.dev",
    "azurewebsites.net",
    "azurestaticapps.net",
    "cloudapp.azure.com",
    "s3.amazonaws.com",
    "execute-api.amazonaws.com",
    // Shared CDN and cloud infrastructure fronts
    "cloudfront.net",
    "azureedge.net",
    "azurefd.net",
    "blob.core.windows.net",
    "akamaiedge.net",
    "akamaihd.net",
    "edgekey.net",
    "edgesuite.net",
    "fastly.net",
    "fastlylb.net",
    "cloudflare.net",
    "cloudflare.com",
    "challenges.cloudflare.com",
    // Protected parent platform families (specific subtrees under these remain allowed)
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "microsoft.com",
    "cloud.microsoft",
    "office.com",
    "live.com",
    "bing.com",
    "azure.com",
    "windows.net",
    "github.com",
    "apple.com",
    "icloud.com",
    "amazon.com",
    "amazonaws.com",
    "facebook.com",
    "fbcdn.net",
    "instagram.com",
    "whatsapp.net",
    "x.com",
    "twimg.com",
];

/// Metadata envelope describing a platform-signed content object (`ADR-1062` point 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentEnvelope {
    pub scope: PlatformScope,
    pub tenant: String,
    pub stream: String,
    pub seq: u64,
    pub issued: u64,
    pub expires: u64,
    /// Lowercase 64-character hex SHA-256 digest of the payload bytes.
    pub sha256: String,
    /// Exact byte length of the payload bytes.
    pub size: u64,
}

/// Signed wrapper around a [`ContentEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedEnvelope {
    pub envelope: ContentEnvelope,
    pub key_id: String,
    pub signature: String,
}

/// Expected tenant binding when verifying a [`ContentEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TenantExpectation<'a> {
    /// Only wildcard public content (`tenant == "*"`) is accepted (required for `ClassMap`).
    PublicWildcard,
    /// Exact tenant ID is required; wildcard `"*"` is refused (required for `Entitlement`).
    ExactTenant(&'a str),
    /// Accepts either public `"*"` or the node's linked tenant (when present), e.g. for `Lists`.
    PublicOrTenant(Option<&'a str>),
}

/// Returns `true` only for scopes allowed on a [`ContentEnvelope`].
///
/// `Release`, `ReleaseAuto`, `Timestamp`, and unknown scopes are never valid content envelope
/// scopes (`ADR-1062` points 2–3).
pub const fn is_content_scope(scope: &PlatformScope) -> bool {
    matches!(
        scope,
        PlatformScope::ClassMap | PlatformScope::Lists | PlatformScope::Entitlement
    )
}

/// Rejects JSON values shaped like a policy change assertion (`ADR-1061`, `ADR-1062` point 1)
/// so a passkey assertion is never accepted by the platform content verifier.
pub fn reject_change_assertion_value(value: &Value) -> Result<(), PlatformError> {
    const CHANGE_ASSERTION_FIELDS: &[&str] = &[
        "authenticatorData",
        "clientDataJSON",
        "signed_at",
        "signer_key_id",
        "change_id",
        "entries",
        "reads",
    ];
    if let Some(obj) = value.as_object()
        && CHANGE_ASSERTION_FIELDS.iter().any(|f| obj.contains_key(*f))
    {
        return Err(PlatformError::ChangeAssertionAsContent);
    }
    Ok(())
}

/// Rejects JSON values shaped like a platform content envelope when presented to a policy
/// change verifier (`ADR-1062` point 1, T36.18 AC 2).
pub fn reject_content_envelope_as_change(value: &Value) -> Result<(), PlatformError> {
    if let Some(obj) = value.as_object()
        && obj.contains_key("envelope")
        && obj.contains_key("key_id")
        && obj.contains_key("signature")
        && !obj.contains_key("authenticatorData")
        && !obj.contains_key("clientDataJSON")
    {
        return Err(PlatformError::ContentAsChangeAssertion);
    }
    Ok(())
}

/// Verifies a [`SignedEnvelope`] parsed from strict I-JSON bytes against `payload`.
pub fn verify_envelope_json(
    raw_signed_json: &[u8],
    payload: &[u8],
    expected_scope: &PlatformScope,
    tenant_expectation: &TenantExpectation<'_>,
    manifest_store: &ManifestStore,
    now: u64,
) -> Result<SignedEnvelope, PlatformError> {
    let value = parse_strict_ijson(raw_signed_json)?;
    reject_change_assertion_value(&value)?;
    let raw_envelope = value
        .as_object()
        .and_then(|obj| obj.get("envelope"))
        .ok_or_else(|| PlatformError::JsonParse("missing 'envelope' object".to_owned()))?;
    let canonical = canonical_json(raw_envelope)?;
    let signed: SignedEnvelope =
        serde_json::from_value(value).map_err(|e| PlatformError::JsonParse(e.to_string()))?;
    verify_envelope_with_canonical(
        &signed,
        &canonical,
        payload,
        expected_scope,
        tenant_expectation,
        manifest_store,
        now,
    )?;
    Ok(signed)
}

/// Verifies a typed [`SignedEnvelope`] and its `payload` against `manifest_store`.
pub fn verify_envelope(
    signed: &SignedEnvelope,
    payload: &[u8],
    expected_scope: &PlatformScope,
    tenant_expectation: &TenantExpectation<'_>,
    manifest_store: &ManifestStore,
    now: u64,
) -> Result<(), PlatformError> {
    let canonical = canonical_json_of(&signed.envelope)?;
    verify_envelope_with_canonical(
        signed,
        &canonical,
        payload,
        expected_scope,
        tenant_expectation,
        manifest_store,
        now,
    )
}

fn verify_envelope_with_canonical(
    signed: &SignedEnvelope,
    canonical_envelope: &[u8],
    payload: &[u8],
    expected_scope: &PlatformScope,
    tenant_expectation: &TenantExpectation<'_>,
    manifest_store: &ManifestStore,
    now: u64,
) -> Result<(), PlatformError> {
    let env = &signed.envelope;

    // 1. Refuse forbidden content scopes (release, release_auto, timestamp, unknown).
    if !is_content_scope(expected_scope) {
        return Err(PlatformError::ForbiddenContentScope {
            scope: expected_scope.to_string(),
        });
    }
    if !is_content_scope(&env.scope) {
        return Err(PlatformError::ForbiddenContentScope {
            scope: env.scope.to_string(),
        });
    }

    // 2. Scope must match the expected consumer scope.
    if env.scope != *expected_scope {
        return Err(PlatformError::ScopeMismatch {
            expected: expected_scope.to_string(),
            actual: env.scope.to_string(),
        });
    }

    // 3. Verify cryptographic signature under a non-revoked manifest key authorized for scope.
    manifest_store.verify_with_scope(
        &signed.key_id,
        &env.scope,
        CONTENT_DOMAIN,
        canonical_envelope,
        &signed.signature,
        now,
    )?;

    // 4. Enforce scope-level and caller tenant rules.
    validate_tenant(&env.scope, &env.tenant, tenant_expectation)?;

    // 5. Validate stream name and validity window (refuse already-expired content on arrival).
    validate_stream_name(&env.stream)?;
    if env.expires <= env.issued {
        return Err(PlatformError::InvalidValidityWindow {
            start: env.issued,
            end: env.expires,
        });
    }
    if now >= env.expires {
        return Err(PlatformError::ContentExpiredOnArrival {
            expires: env.expires,
            now,
        });
    }

    // 6. Verify exact payload size and constant-time SHA-256 match.
    let actual_size = u64::try_from(payload.len()).unwrap_or(u64::MAX);
    if actual_size != env.size {
        return Err(PlatformError::PayloadSizeMismatch {
            expected: env.size,
            actual: actual_size,
        });
    }
    let expected_hash = decode_sha256_hex(&env.sha256)?;
    let actual_hash = sha256(payload);
    if !ct_eq_32(&expected_hash, &actual_hash) {
        return Err(PlatformError::PayloadHashMismatch);
    }

    Ok(())
}

fn validate_tenant(
    scope: &PlatformScope,
    tenant: &str,
    expectation: &TenantExpectation<'_>,
) -> Result<(), PlatformError> {
    if *scope == PlatformScope::ClassMap && tenant != "*" {
        return Err(PlatformError::ClassMapRequiresWildcardTenant {
            actual: tenant.to_owned(),
        });
    }
    if *scope == PlatformScope::Entitlement && tenant == "*" {
        return Err(PlatformError::EntitlementForbidsWildcardTenant);
    }

    match expectation {
        TenantExpectation::PublicWildcard | TenantExpectation::PublicOrTenant(None) => {
            if tenant != "*" {
                return Err(PlatformError::TenantMismatch {
                    expected: "*".to_owned(),
                    actual: tenant.to_owned(),
                });
            }
        }
        TenantExpectation::ExactTenant(expected) => {
            if tenant != *expected {
                return Err(PlatformError::TenantMismatch {
                    expected: (*expected).to_owned(),
                    actual: tenant.to_owned(),
                });
            }
        }
        TenantExpectation::PublicOrTenant(Some(expected)) => {
            if tenant != "*" && tenant != *expected {
                return Err(PlatformError::TenantMismatch {
                    expected: (*expected).to_owned(),
                    actual: tenant.to_owned(),
                });
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_stream_name(stream: &str) -> Result<(), PlatformError> {
    if stream.is_empty() || stream.len() > MAX_STREAM_NAME_LEN {
        return Err(PlatformError::InvalidStreamName(stream.to_owned()));
    }
    if !stream
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(PlatformError::InvalidStreamName(stream.to_owned()));
    }
    Ok(())
}

/// Verified platform content held in [`ContentStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredContent {
    pub signed: SignedEnvelope,
    pub payload: Vec<u8>,
}

/// Health of a single `(scope, stream)` entry in [`ContentStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentHealth {
    /// No content has ever been stored for this stream.
    Missing,
    /// Active content is verified and within its validity window.
    Healthy,
    /// Active content has expired, kept under the freeze rule (`ADR-1062` point 3).
    FrozenExpired { expired_at: u64 },
    /// All versions of this stream were revoked (`compromised_after`); severe alert required.
    ClearedAfterRevocation,
}

/// Outcome of applying a newer manifest's revocations to a stored content stream
/// (`ADR-1062` point 2, security review decision 8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationOutcome {
    /// Compromised version(s) were dropped and an earlier valid version was restored.
    RolledBack {
        scope: PlatformScope,
        stream: String,
        dropped_seq: u64,
        restored_seq: u64,
    },
    /// Compromised version(s) were dropped and no earlier valid version remained; the stream is
    /// now empty and the node must raise a severe health alert.
    ClearedNeedSevereAlert {
        scope: PlatformScope,
        stream: String,
        dropped_seq: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct StreamKey {
    scope: PlatformScope,
    stream: String,
}

#[derive(Debug, Clone)]
struct StreamRecord {
    history: Vec<StoredContent>,
    highest_seq: u64,
    cleared_by_revocation: bool,
}

/// Serializable snapshot of one stored content version for local persistence (`state.db`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedContentEntry {
    pub signed: SignedEnvelope,
    pub payload_b64: String,
}

/// Serializable snapshot of one `(scope, stream)` record in [`ContentStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedContentStream {
    pub scope: PlatformScope,
    pub stream: String,
    pub highest_seq: u64,
    pub cleared_by_revocation: bool,
    pub history: Vec<PersistedContentEntry>,
}

/// Stateful verified content store enforcing monotonic sequence numbers, the freeze rule on
/// expiry, and revocation rollback (`compromised_after`).
#[derive(Debug, Clone, Default)]
pub struct ContentStore {
    streams: BTreeMap<StreamKey, StreamRecord>,
}

impl ContentStore {
    /// Creates an empty [`ContentStore`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of tracked `(scope, stream)` entries in this store.
    pub fn stream_count(&self) -> usize {
        self.streams.len()
    }

    /// Captures a serializable snapshot of all tracked streams and their rollback history.
    pub fn snapshot_streams(&self) -> Vec<PersistedContentStream> {
        use base64::Engine as _;
        self.streams
            .iter()
            .map(|(k, rec)| PersistedContentStream {
                scope: k.scope.clone(),
                stream: k.stream.clone(),
                highest_seq: rec.highest_seq,
                cleared_by_revocation: rec.cleared_by_revocation,
                history: rec
                    .history
                    .iter()
                    .map(|item| PersistedContentEntry {
                        signed: item.signed.clone(),
                        payload_b64: base64::engine::general_purpose::STANDARD
                            .encode(&item.payload),
                    })
                    .collect(),
            })
            .collect()
    }

    /// Re-verifies and restores persisted content streams from local state, enforcing payload
    /// size/SHA-256 integrity, signature verification, and current manifest revocations.
    pub fn restore_streams(
        &mut self,
        streams: Vec<PersistedContentStream>,
        manifest_store: &ManifestStore,
    ) -> Result<Vec<RevocationOutcome>, PlatformError> {
        let manifest = manifest_store
            .current()
            .ok_or(PlatformError::ManifestMissing)?;
        for persisted in streams {
            if !is_content_scope(&persisted.scope) {
                return Err(PlatformError::ForbiddenContentScope {
                    scope: persisted.scope.to_string(),
                });
            }
            validate_stream_name(&persisted.stream)?;
            let mut restored_history =
                Vec::with_capacity(persisted.history.len().min(MAX_STREAM_HISTORY));
            let start = persisted.history.len().saturating_sub(MAX_STREAM_HISTORY);
            for item in persisted.history.into_iter().skip(start) {
                let env = &item.signed.envelope;
                if env.scope != persisted.scope {
                    return Err(PlatformError::ScopeMismatch {
                        expected: persisted.scope.to_string(),
                        actual: env.scope.to_string(),
                    });
                }
                if env.stream != persisted.stream {
                    return Err(PlatformError::InvalidStreamName(env.stream.clone()));
                }
                if env.expires <= env.issued {
                    return Err(PlatformError::InvalidValidityWindow {
                        start: env.issued,
                        end: env.expires,
                    });
                }
                let payload = crate::crypto::decode_base64(&item.payload_b64)?;
                let actual_size = u64::try_from(payload.len()).unwrap_or(u64::MAX);
                if actual_size != env.size {
                    return Err(PlatformError::PayloadSizeMismatch {
                        expected: env.size,
                        actual: actual_size,
                    });
                }
                let expected_hash = decode_sha256_hex(&env.sha256)?;
                let actual_hash = sha256(&payload);
                if !ct_eq_32(&expected_hash, &actual_hash) {
                    return Err(PlatformError::PayloadHashMismatch);
                }
                if manifest.keys.iter().any(|k| k.id == item.signed.key_id) {
                    let canonical = canonical_json_of(env)?;
                    manifest_store.verify_persisted_with_scope(
                        &item.signed.key_id,
                        &env.scope,
                        CONTENT_DOMAIN,
                        &canonical,
                        &item.signed.signature,
                    )?;
                }
                restored_history.push(StoredContent {
                    signed: item.signed,
                    payload,
                });
            }
            let max_history_seq = restored_history
                .iter()
                .map(|c| c.signed.envelope.seq)
                .max()
                .unwrap_or(0);
            let key = StreamKey {
                scope: persisted.scope,
                stream: persisted.stream,
            };
            self.streams.insert(
                key,
                StreamRecord {
                    history: restored_history,
                    highest_seq: persisted.highest_seq.max(max_history_seq),
                    cleared_by_revocation: persisted.cleared_by_revocation,
                },
            );
        }
        Ok(self.apply_manifest_revocations(manifest_store))
    }

    /// Verifies and stores a new content version for `(expected_scope, signed.envelope.stream)`.
    ///
    /// Enforces strictly monotonic `seq` per `(scope, stream)` and keeps prior versions up to
    /// [`MAX_STREAM_HISTORY`] to support revocation rollback.
    pub fn apply(
        &mut self,
        signed: SignedEnvelope,
        payload: Vec<u8>,
        expected_scope: &PlatformScope,
        tenant_expectation: &TenantExpectation<'_>,
        manifest_store: &ManifestStore,
        now: u64,
    ) -> Result<(), PlatformError> {
        verify_envelope(
            &signed,
            &payload,
            expected_scope,
            tenant_expectation,
            manifest_store,
            now,
        )?;
        self.commit_verified(signed, payload)
    }

    /// Verifies and stores a new content version whose signed envelope arrived as strict I-JSON.
    pub fn apply_json(
        &mut self,
        raw_signed_json: &[u8],
        payload: Vec<u8>,
        expected_scope: &PlatformScope,
        tenant_expectation: &TenantExpectation<'_>,
        manifest_store: &ManifestStore,
        now: u64,
    ) -> Result<(), PlatformError> {
        let signed = verify_envelope_json(
            raw_signed_json,
            &payload,
            expected_scope,
            tenant_expectation,
            manifest_store,
            now,
        )?;
        self.commit_verified(signed, payload)
    }

    fn commit_verified(
        &mut self,
        signed: SignedEnvelope,
        payload: Vec<u8>,
    ) -> Result<(), PlatformError> {
        let key = StreamKey {
            scope: signed.envelope.scope.clone(),
            stream: signed.envelope.stream.clone(),
        };
        let incoming_seq = signed.envelope.seq;

        if let Some(existing) = self.streams.get(&key)
            && incoming_seq <= existing.highest_seq
        {
            return Err(PlatformError::ContentRollback {
                stream: key.stream,
                current_seq: existing.highest_seq,
                incoming_seq,
            });
        }

        let record = self.streams.entry(key).or_insert_with(|| StreamRecord {
            history: Vec::new(),
            highest_seq: 0,
            cleared_by_revocation: false,
        });
        record.highest_seq = incoming_seq;
        record.cleared_by_revocation = false;
        record.history.push(StoredContent { signed, payload });
        if record.history.len() > MAX_STREAM_HISTORY {
            record.history.remove(0);
        }
        Ok(())
    }

    /// Returns the currently active content for `(scope, stream)`, if any.
    ///
    /// Under the freeze rule (`ADR-1062` point 3), expired content is still returned here rather
    /// than emptied; check [`ContentStore::stream_health`] for staleness.
    pub fn active(&self, scope: &PlatformScope, stream: &str) -> Option<&StoredContent> {
        let key = StreamKey {
            scope: scope.clone(),
            stream: stream.to_owned(),
        };
        self.streams.get(&key).and_then(|r| r.history.last())
    }

    /// Returns the sequence number of the currently active content for `(scope, stream)`.
    pub fn active_seq(&self, scope: &PlatformScope, stream: &str) -> Option<u64> {
        self.active(scope, stream).map(|c| c.signed.envelope.seq)
    }

    /// Returns the health status of `(scope, stream)` at `now`.
    pub fn stream_health(&self, scope: &PlatformScope, stream: &str, now: u64) -> ContentHealth {
        let key = StreamKey {
            scope: scope.clone(),
            stream: stream.to_owned(),
        };
        match self.streams.get(&key) {
            None => ContentHealth::Missing,
            Some(record) => match record.history.last() {
                Some(active) if now >= active.signed.envelope.expires => {
                    ContentHealth::FrozenExpired {
                        expired_at: active.signed.envelope.expires,
                    }
                }
                Some(_) => ContentHealth::Healthy,
                None if record.cleared_by_revocation => ContentHealth::ClearedAfterRevocation,
                None => ContentHealth::Missing,
            },
        }
    }

    /// Returns a map of `stream -> active_seq` for every stream currently holding content.
    pub fn active_stream_seqs(&self) -> BTreeMap<String, u64> {
        let mut out = BTreeMap::new();
        for (key, record) in &self.streams {
            if let Some(active) = record.history.last() {
                out.insert(key.stream.clone(), active.signed.envelope.seq);
            }
        }
        out
    }

    /// Applies revocations from `manifest_store` to every stored stream (`ADR-1062` point 2).
    ///
    /// Any stored version signed by a revoked `key_id` with `issued >= compromised_after` is
    /// dropped. If the active version was dropped, the newest surviving earlier version is
    /// restored; if none remains, the stream is emptied and [`RevocationOutcome::ClearedNeedSevereAlert`]
    /// is returned.
    pub fn apply_manifest_revocations(
        &mut self,
        manifest_store: &ManifestStore,
    ) -> Vec<RevocationOutcome> {
        let mut outcomes = Vec::new();
        for (key, record) in &mut self.streams {
            let prev_active_seq = record.history.last().map(|c| c.signed.envelope.seq);
            record.history.retain(|item| {
                manifest_store
                    .revoked_after(&item.signed.key_id)
                    .is_none_or(|compromised_after| item.signed.envelope.issued < compromised_after)
            });
            let new_active_seq = record.history.last().map(|c| c.signed.envelope.seq);

            if let Some(dropped_seq) = prev_active_seq
                && new_active_seq != Some(dropped_seq)
            {
                if let Some(restored_seq) = new_active_seq {
                    outcomes.push(RevocationOutcome::RolledBack {
                        scope: key.scope.clone(),
                        stream: key.stream.clone(),
                        dropped_seq,
                        restored_seq,
                    });
                } else {
                    record.cleared_by_revocation = true;
                    outcomes.push(RevocationOutcome::ClearedNeedSevereAlert {
                        scope: key.scope.clone(),
                        stream: key.stream.clone(),
                        dropped_seq,
                    });
                }
            }
        }
        outcomes
    }
}

/// Match kind for a rule in a signed class map (`ADR-1060`, `ADR-1062` point 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassMapMatchKind {
    Exact,
    Subtree,
}

/// One domain rule in a signed class map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassMapRule {
    pub domain: String,
    pub match_kind: ClassMapMatchKind,
    pub class_id: u16,
}

/// Validates class-map rules against the node's caps and protected-parent denylist
/// (`ADR-1062` point 3, `docs/design/shadow-ai.md` §Validator).
///
/// - Refuses maps exceeding [`MAX_CLASS_MAP_PATTERNS`] patterns or [`MAX_CLASS_MAP_CLASSES`] classes.
/// - Refuses non-canonical domains (uppercase, trailing dot, invalid labels).
/// - Refuses any single-label TLD.
/// - Refuses any subtree rule at or above an entry in [`PROTECTED_PARENT_DENYLIST`].
/// - Refuses any exact rule matching an entry in [`PUBLIC_SUFFIX_DENYLIST`].
pub fn validate_class_map_rules(rules: &[ClassMapRule]) -> Result<(), PlatformError> {
    if rules.len() > MAX_CLASS_MAP_PATTERNS {
        return Err(PlatformError::ClassMapCapExceeded {
            detail: format!(
                "{} patterns exceeds maximum of {MAX_CLASS_MAP_PATTERNS}",
                rules.len()
            ),
        });
    }

    let mut classes = HashSet::new();
    for rule in rules {
        classes.insert(rule.class_id);
        validate_class_map_domain(&rule.domain, rule.match_kind)?;
    }

    if classes.len() > MAX_CLASS_MAP_CLASSES {
        return Err(PlatformError::ClassMapCapExceeded {
            detail: format!(
                "{} distinct classes exceeds maximum of {MAX_CLASS_MAP_CLASSES}",
                classes.len()
            ),
        });
    }

    Ok(())
}

/// Validates a single class-map domain against canonical DNS syntax and protected-parent rules.
pub fn validate_class_map_domain(
    domain: &str,
    match_kind: ClassMapMatchKind,
) -> Result<(), PlatformError> {
    if !is_canonical_domain(domain) {
        return Err(PlatformError::InvalidClassMapDomain {
            domain: domain.to_owned(),
        });
    }

    // Any single-label domain is a TLD (public suffix) and is always refused.
    if !domain.contains('.') {
        return Err(PlatformError::ProtectedParentForbidden {
            domain: domain.to_owned(),
            parent: domain.to_owned(),
        });
    }

    match match_kind {
        ClassMapMatchKind::Subtree => {
            for &protected in PROTECTED_PARENT_DENYLIST {
                if domain == protected || is_strict_ancestor(domain, protected) {
                    return Err(PlatformError::ProtectedParentForbidden {
                        domain: domain.to_owned(),
                        parent: protected.to_owned(),
                    });
                }
            }
        }
        ClassMapMatchKind::Exact => {
            for &suffix in PUBLIC_SUFFIX_DENYLIST {
                if domain == suffix {
                    return Err(PlatformError::ProtectedParentForbidden {
                        domain: domain.to_owned(),
                        parent: suffix.to_owned(),
                    });
                }
            }
        }
    }

    Ok(())
}

/// Returns `true` when `candidate` is a strict DNS ancestor of `descendant` (e.g.
/// `candidate = "core.windows.net"` is a strict ancestor of `descendant = "blob.core.windows.net"`).
fn is_strict_ancestor(candidate: &str, descendant: &str) -> bool {
    descendant.len() > candidate.len()
        && descendant.ends_with(candidate)
        && descendant.as_bytes()[descendant.len() - candidate.len() - 1] == b'.'
}

/// Checks canonical lowercase A-label domain syntax (no trailing dot, no uppercase, valid labels).
fn is_canonical_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        {
            return false;
        }
    }
    true
}

/// Enforces that platform-signed lists are never configured as allow sources (`ADR-1062` point 3).
pub const fn validate_platform_list_usage(is_allow_source: bool) -> Result<(), PlatformError> {
    if is_allow_source {
        return Err(PlatformError::AllowSourceForbidden);
    }
    Ok(())
}

/// Decision returned by [`evaluate_pattern_hold`] (`ADR-1062` point 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatternHoldDecision {
    /// Growth is within `MAX_UNHELD_PATTERN_GROWTH` (<= 1,000 added patterns); apply now.
    ApplyImmediately { added: usize },
    /// Growth exceeds 1,000 added patterns; hold for 72 hours unless released/refused by an admin.
    Hold { added: usize, release_at: u64 },
}

/// Evaluates whether a new content version's pattern growth triggers the 72-hour hold
/// (`ADR-1062` point 3).
pub const fn evaluate_pattern_hold(
    prev_patterns: usize,
    new_patterns: usize,
    now: u64,
) -> PatternHoldDecision {
    let added = new_patterns.saturating_sub(prev_patterns);
    if added > MAX_UNHELD_PATTERN_GROWTH {
        PatternHoldDecision::Hold {
            added,
            release_at: now.saturating_add(PATTERN_HOLD_DURATION_SECS),
        }
    } else {
        PatternHoldDecision::ApplyImmediately { added }
    }
}

/// Stateful lifecycle for a version placed under the 72-hour pattern growth hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatternHoldState {
    Held {
        added: usize,
        held_at: u64,
        release_at: u64,
    },
    AdminReleased,
    AdminRefused,
}

impl PatternHoldState {
    /// Creates a held state when [`evaluate_pattern_hold`] requires a hold, or `None` when the
    /// version may apply immediately.
    pub const fn from_growth(prev_patterns: usize, new_patterns: usize, now: u64) -> Option<Self> {
        match evaluate_pattern_hold(prev_patterns, new_patterns, now) {
            PatternHoldDecision::ApplyImmediately { .. } => None,
            PatternHoldDecision::Hold { added, release_at } => Some(Self::Held {
                added,
                held_at: now,
                release_at,
            }),
        }
    }

    /// Returns `true` when the held version may now be activated (either the 72-hour hold
    /// elapsed or an admin explicitly released it).
    pub const fn can_apply(self, now: u64) -> bool {
        match self {
            Self::Held { release_at, .. } => now >= release_at,
            Self::AdminReleased => true,
            Self::AdminRefused => false,
        }
    }

    /// Allows an admin to release a held version before the 72-hour timer expires.
    pub const fn admin_release(&mut self) {
        if matches!(*self, Self::Held { .. }) {
            *self = Self::AdminReleased;
        }
    }

    /// Allows an admin to refuse a held version permanently (keeping the previous good version).
    pub const fn admin_refuse(&mut self) {
        if matches!(*self, Self::Held { .. }) {
            *self = Self::AdminRefused;
        }
    }
}
