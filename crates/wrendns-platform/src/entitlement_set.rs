// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-912 (T36.37, ADR-1249, `spec/14` §6.9 "What the node checks") — takes the set of a
//! tenant's signed statements and its signed timestamp, as it came from the cloud link.
//!
//! Each object is checked by itself, in the order of §6.9. One that fails is left out with its
//! reason and nothing of its contents, and what is held stays. No I/O.

use std::collections::BTreeMap;

use crate::crypto::{ct_eq_32, decode_sha256_hex, encode_base64, sha256};
use crate::entitlement::check_stream_kind;
use crate::entitlement::{EntitlementStatement, EntitlementStore};
use crate::envelope::{ContentEnvelope, SignedEnvelope, validate_stream_name};
use crate::error::PlatformError;
use crate::jcs::{CONTENT_DOMAIN, parse_canonical_ijson, parse_strict_ijson};
use crate::manifest::{KeyAlgorithm, ManifestStore, PlatformScope};
use crate::timestamp::{SignedTimestamp, TimestampStatement};

/// The most statements of a set; of more, none is taken (Appendix A).
pub const MAX_SET_STATEMENTS: usize = 32;
/// The longest `envelope` of a statement.
pub const MAX_ENVELOPE_BYTES: usize = 1_024;
/// The longest `payload` of a statement.
pub const MAX_PAYLOAD_BYTES: usize = 4_096;
/// The longest `statement` of a timestamp.
pub const MAX_TIMESTAMP_BYTES: usize = 4_096;
/// The longest `key_id`.
pub const MAX_KEY_ID_BYTES: usize = 128;
/// The longest `signature`. Only one of [`SIGNATURE_BYTES`] can verify.
pub const MAX_SIGNATURE_BYTES: usize = 128;
/// The bytes r and s of an ECDSA P-256 signature.
const SIGNATURE_BYTES: usize = 64;

/// One signed statement of a set, as it arrived.
#[derive(Debug, Clone, Copy)]
pub struct SetStatement<'a> {
    pub envelope: &'a [u8],
    pub key_id: &'a str,
    pub signature: &'a [u8],
    pub payload: &'a [u8],
}

/// The tenant's signed timestamp of a set, as it arrived.
#[derive(Debug, Clone, Copy)]
pub struct SetTimestamp<'a> {
    pub statement: &'a [u8],
    pub key_id: &'a str,
    pub signature: &'a [u8],
}

/// What became of one statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatementOutcome {
    /// It counts now.
    Taken { product: String },
    /// It is for other clusters: kept in place of the older one, and gives no licence here.
    OtherClusters { product: String },
    /// The very same envelope is held: nothing changed.
    Unchanged { product: String },
    /// Left out. The reason is a fixed code ([`PlatformError::reason_code`]).
    Refused { reason: &'static str },
}

/// What became of the timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampOutcome {
    Taken,
    /// Nothing changed and it is no fault: the very same statement is held, or it is kept for no
    /// stream.
    Unchanged,
    Refused {
        reason: &'static str,
    },
}

/// The result of [`take_set`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetOutcome {
    /// One for each statement of the set, in the order of the set.
    pub statements: Vec<StatementOutcome>,
    /// `None` when the set has no timestamp.
    pub timestamp: Option<TimestampOutcome>,
    /// The timestamp names a newer key manifest than the held one, or a key is not in the held
    /// one: fetch the manifest and take the set again.
    pub manifest_needed: bool,
}

/// A statement that passed checks 1 and 2, so that it names a product and a stream.
struct Formed {
    envelope: ContentEnvelope,
    statement: EntitlementStatement,
}

/// REQ: CLD-912 (T36.37) — takes a set into `store`. `now` is the node's time, not before the
/// signed times that it holds.
pub fn take_set(
    store: &mut EntitlementStore,
    statements: &[SetStatement<'_>],
    timestamp: Option<SetTimestamp<'_>>,
    manifest_store: &ManifestStore,
    now: u64,
) -> SetOutcome {
    let mut manifest_needed = false;
    let tenant = store.link_ids().map(|(tenant, _)| tenant.to_owned());
    let cluster = store.link_ids().map(|(_, cluster)| cluster.to_owned());

    let results = if statements.len() > MAX_SET_STATEMENTS {
        statements
            .iter()
            .map(|_| refused(&PlatformError::TooManyStatements))
            .collect()
    } else {
        let formed: Vec<_> = statements.iter().map(check_form).collect();
        let mut products = BTreeMap::<String, usize>::new();
        let mut streams = BTreeMap::<String, usize>::new();
        for f in formed.iter().flatten() {
            *products.entry(f.statement.product.clone()).or_default() += 1;
            *streams.entry(f.envelope.stream.clone()).or_default() += 1;
        }
        statements
            .iter()
            .zip(formed)
            .map(|(object, formed)| {
                let taken = formed.and_then(|f| {
                    if products.get(&f.statement.product) > Some(&1)
                        || streams.get(&f.envelope.stream) > Some(&1)
                    {
                        return Err(PlatformError::NamedTwice);
                    }
                    take_statement(
                        store,
                        object,
                        f,
                        (tenant.as_deref(), cluster.as_deref()),
                        manifest_store,
                        now,
                        &mut manifest_needed,
                    )
                });
                taken.unwrap_or_else(|err| refused(&err))
            })
            .collect()
    };

    let timestamp = timestamp.map(|object| {
        take_timestamp(store, object, manifest_store, now, &mut manifest_needed).unwrap_or_else(
            |err| TimestampOutcome::Refused {
                reason: err.reason_code(),
            },
        )
    });

    SetOutcome {
        statements: results,
        timestamp,
        manifest_needed,
    }
}

const fn refused(err: &PlatformError) -> StatementOutcome {
    StatementOutcome::Refused {
        reason: err.reason_code(),
    }
}

fn check_lengths(object: &[u8], max: usize, key_id: &str, signature: &[u8]) -> bool {
    (1..=max).contains(&object.len())
        && (1..=MAX_KEY_ID_BYTES).contains(&key_id.len())
        && signature.len() <= MAX_SIGNATURE_BYTES
}

/// Checks 1 and 2: the lengths, and the form of the envelope and the payload.
fn check_form(object: &SetStatement<'_>) -> Result<Formed, PlatformError> {
    if !check_lengths(
        object.envelope,
        MAX_ENVELOPE_BYTES,
        object.key_id,
        object.signature,
    ) || !(1..=MAX_PAYLOAD_BYTES).contains(&object.payload.len())
    {
        return Err(PlatformError::ObjectLength);
    }
    let envelope: ContentEnvelope = serde_json::from_value(parse_canonical_ijson(object.envelope)?)
        .map_err(|e| PlatformError::JsonParse(e.to_string()))?;
    validate_stream_name(&envelope.stream)?;
    let payload = parse_strict_ijson(object.payload)?;
    let size = u64::try_from(object.payload.len()).unwrap_or(u64::MAX);
    if size != envelope.size {
        return Err(PlatformError::PayloadSizeMismatch {
            expected: envelope.size,
            actual: size,
        });
    }
    if !ct_eq_32(
        &decode_sha256_hex(&envelope.sha256)?,
        &sha256(object.payload),
    ) {
        return Err(PlatformError::PayloadHashMismatch);
    }
    let statement: EntitlementStatement = serde_json::from_value(payload)
        .map_err(|e| PlatformError::InvalidEntitlementField(e.to_string()))?;
    if statement.id.is_empty() || statement.product.is_empty() {
        return Err(PlatformError::InvalidEntitlementField(
            "id and product must not be empty".to_owned(),
        ));
    }
    Ok(Formed {
        envelope,
        statement,
    })
}

fn is_tenant_id(tenant: &str) -> bool {
    tenant.len() == 32
        && tenant
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Checks 3 to 7.
fn take_statement(
    store: &mut EntitlementStore,
    object: &SetStatement<'_>,
    formed: Formed,
    (tenant, cluster): (Option<&str>, Option<&str>),
    manifest_store: &ManifestStore,
    now: u64,
    manifest_needed: &mut bool,
) -> Result<StatementOutcome, PlatformError> {
    let Formed {
        envelope,
        statement,
    } = formed;

    // 3. Scope, in both.
    for scope in [&envelope.scope, &statement.scope] {
        if *scope != PlatformScope::Entitlement {
            return Err(PlatformError::ScopeMismatch {
                expected: PlatformScope::Entitlement.to_string(),
                actual: scope.to_string(),
            });
        }
    }
    check_stream_kind(&envelope.stream)?;
    // 4. The linked tenant, in both. `*` is no tenant ID.
    let linked = tenant.ok_or(PlatformError::ClusterNotLinked)?;
    for named in [envelope.tenant.as_str(), statement.tenant.as_str()] {
        if !is_tenant_id(named) {
            return Err(PlatformError::InvalidTenantId);
        }
        if named != linked {
            return Err(PlatformError::TenantMismatch {
                expected: linked.to_owned(),
                actual: named.to_owned(),
            });
        }
    }
    // 5. Other clusters: checked like any other, kept and not used.
    let for_this_cluster = statement
        .clusters
        .as_ref()
        .is_none_or(|all| all.iter().any(|c| Some(c.as_str()) == cluster));
    // 6. Sequence and stream.
    if envelope.seq != statement.sequence {
        return Err(PlatformError::EntitlementStatementMismatch(
            "statement sequence differs from envelope seq".to_owned(),
        ));
    }
    let product = statement.product.clone();
    if store.held_envelope(&product, &envelope).is_some() {
        return Ok(StatementOutcome::Unchanged { product });
    }
    let signed = SignedEnvelope {
        envelope,
        key_id: object.key_id.to_owned(),
        signature: encode_base64(object.signature),
    };
    store.check_new(&signed, &statement, manifest_store)?;
    // 7. Signature, key, and the ends of the envelope and the manifest.
    check_key(
        manifest_store,
        object.key_id,
        object.signature,
        manifest_needed,
    )?;
    manifest_store.verify_with_scope(
        object.key_id,
        &PlatformScope::Entitlement,
        CONTENT_DOMAIN,
        object.envelope,
        &signed.signature,
        now,
    )?;
    let (issued, expires) = (signed.envelope.issued, signed.envelope.expires);
    if expires <= issued {
        return Err(PlatformError::InvalidValidityWindow {
            start: issued,
            end: expires,
        });
    }
    if now >= expires {
        return Err(PlatformError::ContentExpiredOnArrival { expires, now });
    }

    store.keep(signed, object.payload.to_vec(), statement);
    Ok(if for_this_cluster {
        StatementOutcome::Taken { product }
    } else {
        StatementOutcome::OtherClusters { product }
    })
}

/// Notes a key that the held manifest does not know, and refuses what is no P-256 signature of 64
/// bytes.
fn check_key(
    manifest_store: &ManifestStore,
    key_id: &str,
    signature: &[u8],
    manifest_needed: &mut bool,
) -> Result<(), PlatformError> {
    let key = manifest_store
        .current()
        .and_then(|m| m.keys.iter().find(|k| k.id == key_id));
    if key.is_none() && manifest_store.revoked_after(key_id).is_none() {
        *manifest_needed = true;
    }
    if key.is_some_and(|k| k.alg != KeyAlgorithm::EcdsaP256) {
        return Err(PlatformError::SignatureAlgorithm);
    }
    if signature.len() != SIGNATURE_BYTES {
        return Err(PlatformError::InvalidSignatureEncoding(
            "expected the 64 bytes r and s".to_owned(),
        ));
    }
    Ok(())
}

/// The timestamp's own checks, whatever became of the statements.
fn take_timestamp(
    store: &mut EntitlementStore,
    object: SetTimestamp<'_>,
    manifest_store: &ManifestStore,
    now: u64,
    manifest_needed: &mut bool,
) -> Result<TimestampOutcome, PlatformError> {
    if !check_lengths(
        object.statement,
        MAX_TIMESTAMP_BYTES,
        object.key_id,
        object.signature,
    ) {
        return Err(PlatformError::ObjectLength);
    }
    let statement: TimestampStatement =
        serde_json::from_value(parse_canonical_ijson(object.statement)?)
            .map_err(|e| PlatformError::JsonParse(e.to_string()))?;
    if statement.manifest_seq > manifest_store.current_seq().unwrap_or(0) {
        *manifest_needed = true;
    }
    if store.link_ids().is_none() {
        return Err(PlatformError::ClusterNotLinked);
    }
    if store.timestamps().holds(&statement) {
        // A stream that was cleared gets it again; of what is held nothing is replaced.
        let before = store.timestamps().streams_len();
        store.timestamps_mut().fill(&statement);
        store.trim_timestamps();
        return Ok(if store.timestamps().streams_len() > before {
            TimestampOutcome::Taken
        } else {
            TimestampOutcome::Unchanged
        });
    }
    check_key(
        manifest_store,
        object.key_id,
        object.signature,
        manifest_needed,
    )?;
    let signed = SignedTimestamp {
        statement,
        key_id: object.key_id.to_owned(),
        signature: encode_base64(object.signature),
    };
    store
        .timestamps_mut()
        .apply_new(&signed, object.statement, manifest_store, now)?;
    store.trim_timestamps();
    Ok(if store.timestamps().holds(&signed.statement) {
        TimestampOutcome::Taken
    } else {
        TimestampOutcome::Unchanged
    })
}
