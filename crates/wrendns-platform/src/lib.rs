// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-912 (T36.18, ADR-1062), API-906 (T31.21, ADR-1121 point 17) — pure, verified
//! platform channel library and licensed companion entitlement verifier.
//!
//! Runs completely off the DNS query hot path (`CLU-004`): no network I/O, no locks, no `unsafe`,
//! and zero new external crate dependencies.

pub mod crypto;
pub mod entitlement;
pub mod entitlement_set;
pub mod envelope;
pub mod error;
pub mod jcs;
pub mod manifest;
pub mod timestamp;

pub use entitlement::{
    DroppedStatements, EndedReason, EntitlementStatement, EntitlementStatus, EntitlementStore,
    KEPT_AFTER_END_DAYS, MAX_BILLING_GRACE_DAYS, MAX_EARLIER_STATEMENTS, MAX_OFFLINE_GRACE_DAYS,
    RetiredStatement, RevocationLimits, StoredEntitlement,
};
pub use entitlement_set::{
    MAX_ENVELOPE_BYTES, MAX_KEY_ID_BYTES, MAX_PAYLOAD_BYTES, MAX_SET_STATEMENTS,
    MAX_SIGNATURE_BYTES, MAX_TIMESTAMP_BYTES, SetOutcome, SetStatement, SetTimestamp,
    StatementOutcome, TimestampOutcome, take_set,
};
pub use envelope::{
    ClassMapMatchKind, ClassMapRule, ContentEnvelope, ContentHealth, ContentStore,
    MAX_CLASS_MAP_CLASSES, MAX_CLASS_MAP_PATTERNS, MAX_UNHELD_PATTERN_GROWTH,
    PATTERN_HOLD_DURATION_SECS, PROTECTED_PARENT_DENYLIST, PUBLIC_SUFFIX_DENYLIST,
    PatternHoldDecision, PatternHoldState, PersistedContentEntry, PersistedContentStream,
    RevocationOutcome, SignedEnvelope, StoredContent, TenantExpectation, evaluate_pattern_hold,
    is_content_scope, reject_change_assertion_value, reject_content_envelope_as_change,
    validate_class_map_domain, validate_class_map_rules, validate_platform_list_usage,
    verify_envelope, verify_envelope_json,
};
pub use error::PlatformError;
pub use jcs::{
    CHANGE_DOMAIN, CONTENT_DOMAIN, IJSON_MAX_SAFE_INT, MANIFEST_DOMAIN, MAX_JSON_BYTES,
    MAX_JSON_DEPTH, TIMESTAMP_DOMAIN, canonical_json, canonical_json_of, domain_input,
    parse_canonical_ijson, parse_strict_ijson,
};
pub use manifest::{
    KeyAlgorithm, KeyManifest, ManifestHealth, ManifestKey, ManifestStore, PlatformScope,
    RELEASE_ROOT_KEYS, ROOT_A_KEY_ID, ROOT_B_KEY_ID, RevokedKey, RootKeys, RootSlot,
    SignedManifest, SignedTime,
};
pub use timestamp::{
    FreshnessStatus, MAX_TIMESTAMP_LIFETIME_SECS, SignedTimestamp, StaleReason,
    TENANT_STREAM_PREFIX, TenantTimestamps, TimestampStatement, TimestampStore,
};
