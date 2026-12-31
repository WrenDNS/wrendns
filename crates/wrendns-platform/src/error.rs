// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-912, API-906 — typed refusal errors with stable audit reason codes.

use thiserror::Error;

/// Every refusal from the platform channel or companion entitlement verifier carries a
/// structured variant and a stable `snake_case` [`PlatformError::reason_code`] for audit logs
/// and health reporting (`ADR-1062`, `ADR-1121` point 17).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PlatformError {
    // --- JCS & Strict I-JSON ---
    #[error("JSON parse error: {0}")]
    JsonParse(String),
    #[error("duplicate JSON object key: {0}")]
    DuplicateJsonKey(String),
    #[error("JSON nesting depth exceeded maximum ({max})")]
    JsonNestingTooDeep { max: usize },
    #[error("JSON input size ({actual} bytes) exceeds maximum ({max} bytes)")]
    JsonInputTooLarge { actual: usize, max: usize },
    #[error("trailing data after JSON value")]
    TrailingJsonData,
    #[error("UTF-8 BOM is not permitted in strict I-JSON")]
    Utf8BomNotAllowed,
    #[error("the bytes are not the canonical form (RFC 8785)")]
    NotCanonicalJson,
    #[error("non-finite floating-point number is not permitted in JCS")]
    NonFiniteNumber,
    #[error("integer {value} is outside the I-JSON exact IEEE-754 range")]
    IntegerOutOfRange { value: String },

    // --- Cryptography ---
    #[error("invalid base64 encoding")]
    InvalidBase64,
    #[error("invalid public key encoding: {0}")]
    InvalidPublicKey(String),
    #[error("invalid signature encoding: {0}")]
    InvalidSignatureEncoding(String),
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("platform root keys are not configured")]
    UnconfiguredRootKeys,
    #[error("invalid sha256 hex digest")]
    InvalidSha256Format,

    // --- Key Manifest (ADR-1062 point 2) ---
    #[error("unknown root key id: {key_id}")]
    UnknownRootKey { key_id: String },
    #[error("no verified key manifest is currently held")]
    ManifestMissing,
    #[error("manifest sequence rollback: incoming {incoming_seq} <= current {current_seq}")]
    ManifestRollback { current_seq: u64, incoming_seq: u64 },
    #[error("manifest is already expired on arrival (expires={expires}, now={now})")]
    ManifestExpiredOnArrival { expires: u64, now: u64 },
    #[error("held key manifest has expired (expires={expires}, now={now})")]
    ManifestExpired { expires: u64, now: u64 },
    #[error("invalid validity window: not_after/expires ({end}) <= not_before/issued ({start})")]
    InvalidValidityWindow { start: u64, end: u64 },
    #[error("invalid key manifest structure: {0}")]
    InvalidManifestStructure(String),
    #[error("unknown signing key id: {key_id}")]
    UnknownSigningKey { key_id: String },
    #[error("signing key {key_id} was revoked (compromised_after={compromised_after})")]
    KeyRevoked {
        key_id: String,
        compromised_after: u64,
    },
    #[error("signing key {key_id} is not yet valid (not_before={not_before}, now={now})")]
    KeyNotYetValid {
        key_id: String,
        not_before: u64,
        now: u64,
    },
    #[error("signing key {key_id} has expired (not_after={not_after}, now={now})")]
    KeyExpired {
        key_id: String,
        not_after: u64,
        now: u64,
    },
    #[error("signing key {key_id} is not authorized for scope {scope}")]
    ScopeNotAuthorized { key_id: String, scope: String },

    // --- Content Envelopes & Scope Rules (ADR-1062 point 3) ---
    #[error("scope {scope} is not permitted on a content envelope")]
    ForbiddenContentScope { scope: String },
    #[error("content envelope scope mismatch: expected {expected}, got {actual}")]
    ScopeMismatch { expected: String, actual: String },
    #[error("class_map content must carry wildcard tenant '*', got '{actual}'")]
    ClassMapRequiresWildcardTenant { actual: String },
    #[error("entitlement content must never carry wildcard tenant '*'")]
    EntitlementForbidsWildcardTenant,
    #[error("tenant mismatch: expected '{expected}', got '{actual}'")]
    TenantMismatch { expected: String, actual: String },
    #[error("invalid stream name: {0}")]
    InvalidStreamName(String),
    #[error("payload size mismatch: envelope declared {expected} bytes, got {actual}")]
    PayloadSizeMismatch { expected: u64, actual: u64 },
    #[error("payload SHA-256 digest does not match content envelope")]
    PayloadHashMismatch,
    #[error("content envelope is already expired on arrival (expires={expires}, now={now})")]
    ContentExpiredOnArrival { expires: u64, now: u64 },
    #[error(
        "content sequence rollback on stream '{stream}': incoming {incoming_seq} <= current {current_seq}"
    )]
    ContentRollback {
        stream: String,
        current_seq: u64,
        incoming_seq: u64,
    },
    #[error("change assertion cannot be accepted as platform content")]
    ChangeAssertionAsContent,
    #[error("platform content envelope cannot be accepted as a policy change assertion")]
    ContentAsChangeAssertion,
    #[error("class map places a rule at or above protected parent '{parent}': '{domain}'")]
    ProtectedParentForbidden { domain: String, parent: String },
    #[error("invalid domain in class map: '{domain}'")]
    InvalidClassMapDomain { domain: String },
    #[error("class map exceeds node cap ({detail})")]
    ClassMapCapExceeded { detail: String },
    #[error("platform-signed lists are never permitted as allow sources")]
    AllowSourceForbidden,

    // --- Timestamp Freshness Role (ADR-1062 point 2) ---
    #[error("timestamp lifetime ({lifetime_secs}s) exceeds 24-hour maximum ({max_secs}s)")]
    TimestampLifetimeExceeded { lifetime_secs: u64, max_secs: u64 },
    #[error("timestamp statement is already expired on arrival (expires={expires}, now={now})")]
    TimestampExpiredOnArrival { expires: u64, now: u64 },
    #[error("an entitlement's stream does not begin with `entitlement:`: `{stream}`")]
    EntitlementStreamKind { stream: String },
    #[error("timestamp names the stream `{stream}`, which its kind does not name")]
    TimestampStreamKind { stream: String },
    #[error(
        "timestamp rollback: incoming issued={incoming_issued} (manifest_seq={incoming_manifest_seq}) regresses held issued={current_issued} (manifest_seq={current_manifest_seq})"
    )]
    TimestampRollback {
        current_issued: u64,
        incoming_issued: u64,
        current_manifest_seq: u64,
        incoming_manifest_seq: u64,
    },

    // --- Licensed Companion Entitlements (API-906, ADR-1121 point 17) ---
    #[error("licensed companion entitlements require a linked WrenDNS Cloud cluster")]
    ClusterNotLinked,
    #[error("entitlement statement does not match its content envelope: {0}")]
    EntitlementStatementMismatch(String),
    #[error(
        "entitlement sequence rollback for product '{product}': incoming {incoming_seq} <= current {current_seq}"
    )]
    EntitlementRollback {
        product: String,
        current_seq: u64,
        incoming_seq: u64,
    },
    #[error("invalid entitlement field: {0}")]
    InvalidEntitlementField(String),

    // --- A set from the cloud link (ADR-1249) ---
    #[error("a part of the object is outside its length bounds")]
    ObjectLength,
    #[error("the set has more statements than a set may have")]
    TooManyStatements,
    #[error("the set names this product or stream twice")]
    NamedTwice,
    #[error("the tenant is not 32 lowercase hexadecimal characters")]
    InvalidTenantId,
    #[error("the key is not an ECDSA P-256 key")]
    SignatureAlgorithm,
}

impl PlatformError {
    /// Stable `snake_case` reason code suitable for audit logs, metrics, and API refusals.
    pub const fn reason_code(&self) -> &'static str {
        match self {
            Self::JsonParse(_) => "json_parse_error",
            Self::DuplicateJsonKey(_) => "duplicate_json_key",
            Self::JsonNestingTooDeep { .. } => "json_nesting_too_deep",
            Self::JsonInputTooLarge { .. } => "json_input_too_large",
            Self::TrailingJsonData => "trailing_json_data",
            Self::Utf8BomNotAllowed => "utf8_bom_not_allowed",
            Self::NotCanonicalJson => "not_canonical_json",
            Self::NonFiniteNumber => "non_finite_number",
            Self::IntegerOutOfRange { .. } => "integer_out_of_range",
            Self::InvalidBase64 => "invalid_base64",
            Self::InvalidPublicKey(_) => "invalid_public_key",
            Self::InvalidSignatureEncoding(_) => "invalid_signature_encoding",
            Self::InvalidSignature => "invalid_signature",
            Self::UnconfiguredRootKeys => "unconfigured_root_keys",
            Self::InvalidSha256Format => "invalid_sha256_format",
            Self::UnknownRootKey { .. } => "unknown_root_key",
            Self::ManifestMissing => "manifest_missing",
            Self::ManifestRollback { .. } => "manifest_rollback",
            Self::ManifestExpiredOnArrival { .. } => "manifest_expired_on_arrival",
            Self::ManifestExpired { .. } => "platform_keys_expired",
            Self::InvalidValidityWindow { .. } => "invalid_validity_window",
            Self::InvalidManifestStructure(_) => "invalid_manifest_structure",
            Self::UnknownSigningKey { .. } => "unknown_signing_key",
            Self::KeyRevoked { .. } => "key_revoked",
            Self::KeyNotYetValid { .. } => "key_not_yet_valid",
            Self::KeyExpired { .. } => "key_expired",
            Self::ScopeNotAuthorized { .. } => "scope_not_authorized",
            Self::ForbiddenContentScope { .. } => "forbidden_content_scope",
            Self::ScopeMismatch { .. } => "scope_mismatch",
            Self::ClassMapRequiresWildcardTenant { .. } => "class_map_requires_wildcard_tenant",
            Self::EntitlementForbidsWildcardTenant => "entitlement_forbids_wildcard_tenant",
            Self::TenantMismatch { .. } => "tenant_mismatch",
            Self::InvalidStreamName(_) => "invalid_stream_name",
            Self::PayloadSizeMismatch { .. } => "payload_size_mismatch",
            Self::PayloadHashMismatch => "payload_hash_mismatch",
            Self::ContentExpiredOnArrival { .. } => "content_expired_on_arrival",
            Self::ContentRollback { .. } => "content_rollback",
            Self::ChangeAssertionAsContent => "change_assertion_as_content",
            Self::ContentAsChangeAssertion => "content_as_change_assertion",
            Self::ProtectedParentForbidden { .. } => "protected_parent_forbidden",
            Self::InvalidClassMapDomain { .. } => "invalid_class_map_domain",
            Self::ClassMapCapExceeded { .. } => "class_map_cap_exceeded",
            Self::AllowSourceForbidden => "allow_source_forbidden",
            Self::TimestampLifetimeExceeded { .. } => "timestamp_lifetime_exceeded",
            Self::TimestampExpiredOnArrival { .. } => "timestamp_expired_on_arrival",
            Self::TimestampRollback { .. } => "timestamp_rollback",
            Self::ClusterNotLinked => "companion_needs_cloud_link",
            Self::TimestampStreamKind { .. } => "timestamp_stream_kind",
            Self::EntitlementStreamKind { .. } => "entitlement_stream_kind",
            Self::EntitlementStatementMismatch(_) => "entitlement_statement_mismatch",
            Self::EntitlementRollback { .. } => "entitlement_rollback",
            Self::InvalidEntitlementField(_) => "invalid_entitlement_field",
            Self::ObjectLength => "object_length",
            Self::TooManyStatements => "too_many_statements",
            Self::NamedTwice => "named_twice",
            Self::InvalidTenantId => "invalid_tenant_id",
            Self::SignatureAlgorithm => "signature_algorithm",
        }
    }
}
