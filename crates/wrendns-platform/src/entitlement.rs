// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906 (ADR-1121 point 17, `docs/design/companion-plugins.md` §8.18) — licensed
//! companion entitlement verifier built on the ADR-1062 platform channel.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::envelope::{SignedEnvelope, TenantExpectation, verify_envelope, verify_envelope_json};
use crate::error::PlatformError;
use crate::jcs::parse_strict_ijson;
use crate::manifest::{ManifestStore, PlatformScope};
use crate::timestamp::TimestampStore;

/// Node hard upper bound on billing grace (7 days; `ADR-1121` point 17, Q6).
pub const MAX_BILLING_GRACE_DAYS: u32 = 7;

/// Node hard upper bound on offline grace (30 days; `ADR-1121` point 17, Q6).
pub const MAX_OFFLINE_GRACE_DAYS: u32 = 30;

/// Seconds per calendar day.
pub const SECS_PER_DAY: u64 = 86_400;

/// Cloud-signed entitlement payload carried inside an `ADR-1062` [`SignedEnvelope`] with scope
/// `entitlement` (`docs/design/companion-plugins.md` §8.18).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntitlementStatement {
    pub id: String,
    pub scope: PlatformScope,
    pub tenant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clusters: Option<Vec<String>>,
    pub product: String,
    pub edition: String,
    #[serde(default)]
    pub features: Vec<String>,
    #[serde(default)]
    pub limits: BTreeMap<String, u64>,
    pub not_after: u64,
    pub billing_grace_days: u32,
    pub offline_grace_days: u32,
    pub sequence: u64,
}

impl EntitlementStatement {
    /// Effective billing grace capped at [`MAX_BILLING_GRACE_DAYS`] (cloud may shorten, never lengthen).
    pub fn effective_billing_grace_days(&self) -> u32 {
        self.billing_grace_days.min(MAX_BILLING_GRACE_DAYS)
    }

    /// Effective offline grace capped at [`MAX_OFFLINE_GRACE_DAYS`] (cloud may shorten, never lengthen).
    pub fn effective_offline_grace_days(&self) -> u32 {
        self.offline_grace_days.min(MAX_OFFLINE_GRACE_DAYS)
    }
}

/// Verified entitlement record stored as cluster platform state (`ADR-1121` point 17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredEntitlement {
    pub signed: SignedEnvelope,
    /// Verbatim signed payload bytes forwarded to the companion at `/companions/self/entitlement`.
    pub raw_payload: Vec<u8>,
    pub statement: EntitlementStatement,
    /// Timestamp when the node first observed the signing key revoked in the key manifest.
    pub revoked_at: Option<u64>,
}

/// Reason an entitlement transitioned to [`EntitlementStatus::Ended`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndedReason {
    BillingGraceExpired,
    OfflineGraceExpired,
    KeyRevoked,
}

/// Evaluated licence state for a companion product (`API-906`, `docs/design/companion-plugins.md` §8.18).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntitlementStatus {
    /// Cluster is not linked to WrenDNS Cloud (`companion_needs_cloud_link`).
    NeedsCloudLink,
    /// Linked cluster holds no entitlement statement for this product (`companion_not_licensed`).
    NotLicensed,
    /// Active paid period (`now <= not_after`).
    Licensed {
        days_left: u64,
        edition: String,
        features: Vec<String>,
        limits: BTreeMap<String, u64>,
    },
    /// Verified timestamp names a newer entitlement stream sequence; caller should fetch again
    /// without starting any grace countdown.
    FetchNeeded { held_seq: u64, available_seq: u64 },
    /// Verified timestamp after `not_after` proved no renewal; within capped billing grace.
    BillingGrace { days_left: u64 },
    /// No verified timestamp after `not_after` (node offline); within capped offline grace.
    OfflineGrace { days_left: u64 },
    /// Signing key was revoked in manifest; within capped billing grace before ending.
    RevokedBillingGrace { days_left: u64 },
    /// Licence ended; tickets, passes, and API-client access are refused (`companion_not_licensed`).
    Ended { reason: EndedReason },
}

impl EntitlementStatus {
    /// Returns `true` while tickets and passes may still be issued for this companion.
    pub const fn permits_access(&self) -> bool {
        matches!(
            self,
            Self::Licensed { .. }
                | Self::FetchNeeded { .. }
                | Self::BillingGrace { .. }
                | Self::OfflineGrace { .. }
                | Self::RevokedBillingGrace { .. }
        )
    }

    /// Returns the days remaining for `wrendns_companion_entitlement_days_left`, if applicable.
    pub const fn days_left(&self) -> Option<u64> {
        match self {
            Self::Licensed { days_left, .. }
            | Self::BillingGrace { days_left }
            | Self::OfflineGrace { days_left }
            | Self::RevokedBillingGrace { days_left } => Some(*days_left),
            Self::Ended { .. } => Some(0),
            Self::NeedsCloudLink | Self::NotLicensed | Self::FetchNeeded { .. } => None,
        }
    }

    /// Returns the API refusal code when access is denied, or `None` when permitted.
    pub const fn error_code(&self) -> Option<&'static str> {
        match self {
            Self::NeedsCloudLink => Some("companion_needs_cloud_link"),
            Self::NotLicensed | Self::Ended { .. } => Some("companion_not_licensed"),
            Self::Licensed { .. }
            | Self::FetchNeeded { .. }
            | Self::BillingGrace { .. }
            | Self::OfflineGrace { .. }
            | Self::RevokedBillingGrace { .. } => None,
        }
    }
}

#[derive(Debug, Clone)]
struct ClusterLink {
    tenant: String,
    cluster_id: String,
}

/// Verified per-product entitlement store for a WrenDNS cluster (`API-906`, `ADR-1121` point 17).
#[derive(Debug, Clone)]
pub struct EntitlementStore {
    link: Option<ClusterLink>,
    entitlements: BTreeMap<String, StoredEntitlement>,
}

impl EntitlementStore {
    /// Creates a store bound to a linked cluster's `(node_tenant, node_cluster_id)`.
    pub fn new(node_tenant: impl Into<String>, node_cluster_id: impl Into<String>) -> Self {
        Self {
            link: Some(ClusterLink {
                tenant: node_tenant.into(),
                cluster_id: node_cluster_id.into(),
            }),
            entitlements: BTreeMap::new(),
        }
    }

    /// Creates a store representing an unlinked cluster; every entitlement check returns
    /// [`EntitlementStatus::NeedsCloudLink`] and [`EntitlementStore::apply`] refuses statements.
    pub const fn new_unlinked() -> Self {
        Self {
            link: None,
            entitlements: BTreeMap::new(),
        }
    }

    /// Unlinked cluster helper (`docs/design/companion-plugins.md` §8.18).
    pub const fn evaluate_unlinked() -> EntitlementStatus {
        EntitlementStatus::NeedsCloudLink
    }

    /// Returns `true` when this store belongs to a cloud-linked cluster.
    pub const fn is_linked(&self) -> bool {
        self.link.is_some()
    }

    /// Returns the linked `(tenant_id, cluster_id)` pair when bound.
    pub fn link_ids(&self) -> Option<(&str, &str)> {
        self.link
            .as_ref()
            .map(|l| (l.tenant.as_str(), l.cluster_id.as_str()))
    }

    /// Binds this store to `(node_tenant, node_cluster_id)`. If the tenant or cluster ID changed
    /// from an earlier link, any stored entitlements for the previous binding are cleared so
    /// licences never leak across tenants or clusters.
    pub fn set_link(&mut self, node_tenant: impl Into<String>, node_cluster_id: impl Into<String>) {
        let tenant = node_tenant.into();
        let cluster_id = node_cluster_id.into();
        let changed = self
            .link
            .as_ref()
            .is_some_and(|l| l.tenant != tenant || l.cluster_id != cluster_id);
        if changed {
            self.entitlements.clear();
        }
        self.link = Some(ClusterLink { tenant, cluster_id });
    }

    /// Clears the cluster link binding and drops stored entitlements (`ADR-1121` point 17).
    pub fn clear_link(&mut self) {
        self.link = None;
        self.entitlements.clear();
    }

    /// Returns the number of stored companion entitlements.
    pub fn len(&self) -> usize {
        self.entitlements.len()
    }

    /// Returns `true` when no companion entitlements are stored.
    pub fn is_empty(&self) -> bool {
        self.entitlements.is_empty()
    }

    /// Iterates over all stored `(product, StoredEntitlement)` entries in product order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &StoredEntitlement)> {
        self.entitlements.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Returns the stored entitlement record for `product`, if any.
    pub fn get(&self, product: &str) -> Option<&StoredEntitlement> {
        self.entitlements.get(product)
    }

    /// Re-verifies and restores a previously persisted entitlement from local state.
    ///
    /// Unlike [`EntitlementStore::apply`], an expired envelope or expired manifest is permitted so
    /// billing grace, offline grace, and `Ended` states survive process restarts accurately.
    /// Cryptographic integrity (signature when the key is listed in `manifest_store`, exact
    /// payload length, constant-time SHA-256, tenant, and cluster binding) is always checked.
    pub fn restore_stored(
        &mut self,
        signed: SignedEnvelope,
        raw_payload: Vec<u8>,
        revoked_at: Option<u64>,
        manifest_store: &ManifestStore,
        now: u64,
    ) -> Result<&StoredEntitlement, PlatformError> {
        let link = self.link.as_ref().ok_or(PlatformError::ClusterNotLinked)?;
        let env = &signed.envelope;
        if env.scope != PlatformScope::Entitlement {
            return Err(PlatformError::ScopeMismatch {
                expected: PlatformScope::Entitlement.to_string(),
                actual: env.scope.to_string(),
            });
        }
        if env.tenant == "*" {
            return Err(PlatformError::EntitlementForbidsWildcardTenant);
        }
        if env.tenant != link.tenant {
            return Err(PlatformError::TenantMismatch {
                expected: link.tenant.clone(),
                actual: env.tenant.clone(),
            });
        }
        if env.expires <= env.issued {
            return Err(PlatformError::InvalidValidityWindow {
                start: env.issued,
                end: env.expires,
            });
        }
        let actual_size = u64::try_from(raw_payload.len()).unwrap_or(u64::MAX);
        if actual_size != env.size {
            return Err(PlatformError::PayloadSizeMismatch {
                expected: env.size,
                actual: actual_size,
            });
        }
        let expected_hash = crate::crypto::decode_sha256_hex(&env.sha256)?;
        let actual_hash = crate::crypto::sha256(&raw_payload);
        if !crate::crypto::ct_eq_32(&expected_hash, &actual_hash) {
            return Err(PlatformError::PayloadHashMismatch);
        }

        let manifest = manifest_store
            .current()
            .ok_or(PlatformError::ManifestMissing)?;
        let is_revoked = manifest_store.revoked_after(&signed.key_id).is_some();
        if manifest.keys.iter().any(|k| k.id == signed.key_id) {
            let canonical = crate::jcs::canonical_json_of(env)?;
            manifest_store.verify_persisted_with_scope(
                &signed.key_id,
                &PlatformScope::Entitlement,
                crate::jcs::CONTENT_DOMAIN,
                &canonical,
                &signed.signature,
            )?;
        }

        let effective_revoked_at = if is_revoked {
            revoked_at.or(Some(now))
        } else {
            revoked_at
        };
        let product = {
            let entry = self.commit_verified_entitlement(signed, raw_payload, None)?;
            entry.statement.product.clone()
        };
        if let Some(entry) = self.entitlements.get_mut(&product) {
            entry.revoked_at = effective_revoked_at;
        }
        self.entitlements.get(&product).ok_or_else(|| {
            PlatformError::InvalidEntitlementField("store restore failed".to_owned())
        })
    }

    /// Verifies and stores a cloud-signed entitlement envelope and its strict I-JSON payload.
    pub fn apply(
        &mut self,
        signed: SignedEnvelope,
        payload: Vec<u8>,
        manifest_store: &ManifestStore,
        now: u64,
    ) -> Result<&StoredEntitlement, PlatformError> {
        self.apply_inner(signed, payload, None, manifest_store, now)
    }

    /// Verifies and stores an entitlement while also enforcing that `statement.product` matches
    /// `expected_product`.
    pub fn apply_for_product(
        &mut self,
        signed: SignedEnvelope,
        payload: Vec<u8>,
        expected_product: &str,
        manifest_store: &ManifestStore,
        now: u64,
    ) -> Result<&StoredEntitlement, PlatformError> {
        self.apply_inner(signed, payload, Some(expected_product), manifest_store, now)
    }

    /// Verifies and stores an entitlement whose signed envelope arrived as strict I-JSON bytes.
    pub fn apply_json(
        &mut self,
        raw_signed_json: &[u8],
        payload: Vec<u8>,
        expected_product: Option<&str>,
        manifest_store: &ManifestStore,
        now: u64,
    ) -> Result<&StoredEntitlement, PlatformError> {
        let link = self.link.as_ref().ok_or(PlatformError::ClusterNotLinked)?;
        let expectation = TenantExpectation::ExactTenant(&link.tenant);
        let signed = verify_envelope_json(
            raw_signed_json,
            &payload,
            &PlatformScope::Entitlement,
            &expectation,
            manifest_store,
            now,
        )?;
        self.commit_verified_entitlement(signed, payload, expected_product)
    }

    fn apply_inner(
        &mut self,
        signed: SignedEnvelope,
        payload: Vec<u8>,
        expected_product: Option<&str>,
        manifest_store: &ManifestStore,
        now: u64,
    ) -> Result<&StoredEntitlement, PlatformError> {
        let link = self.link.as_ref().ok_or(PlatformError::ClusterNotLinked)?;
        let expectation = TenantExpectation::ExactTenant(&link.tenant);
        verify_envelope(
            &signed,
            &payload,
            &PlatformScope::Entitlement,
            &expectation,
            manifest_store,
            now,
        )?;
        self.commit_verified_entitlement(signed, payload, expected_product)
    }

    fn commit_verified_entitlement(
        &mut self,
        signed: SignedEnvelope,
        payload: Vec<u8>,
        expected_product: Option<&str>,
    ) -> Result<&StoredEntitlement, PlatformError> {
        let link = self.link.as_ref().ok_or(PlatformError::ClusterNotLinked)?;

        let value = parse_strict_ijson(&payload)?;
        let statement: EntitlementStatement = serde_json::from_value(value)
            .map_err(|e| PlatformError::InvalidEntitlementField(e.to_string()))?;

        if statement.id.is_empty() {
            return Err(PlatformError::InvalidEntitlementField(
                "entitlement id must not be empty".to_owned(),
            ));
        }
        if statement.product.is_empty() {
            return Err(PlatformError::InvalidEntitlementField(
                "entitlement product must not be empty".to_owned(),
            ));
        }
        if statement.scope != PlatformScope::Entitlement {
            return Err(PlatformError::ScopeMismatch {
                expected: PlatformScope::Entitlement.to_string(),
                actual: statement.scope.to_string(),
            });
        }
        if statement.tenant == "*" {
            return Err(PlatformError::EntitlementForbidsWildcardTenant);
        }
        if statement.tenant != link.tenant {
            return Err(PlatformError::TenantMismatch {
                expected: link.tenant.clone(),
                actual: statement.tenant,
            });
        }
        if statement.tenant != signed.envelope.tenant {
            return Err(PlatformError::EntitlementStatementMismatch(
                "statement tenant differs from envelope tenant".to_owned(),
            ));
        }
        if statement.sequence != signed.envelope.seq {
            return Err(PlatformError::EntitlementStatementMismatch(format!(
                "statement sequence ({}) differs from envelope seq ({})",
                statement.sequence, signed.envelope.seq
            )));
        }
        if let Some(expected) = expected_product
            && statement.product != expected
        {
            return Err(PlatformError::EntitlementStatementMismatch(format!(
                "expected product '{expected}', got '{}'",
                statement.product
            )));
        }
        if let Some(clusters) = &statement.clusters
            && !clusters.iter().any(|c| c == &link.cluster_id)
        {
            return Err(PlatformError::ClusterNotEntitled {
                cluster_id: link.cluster_id.clone(),
            });
        }

        // Monotonic sequence per (tenant, product): refuses rollback/replay of older statements.
        if let Some(existing) = self.entitlements.get(&statement.product)
            && statement.sequence <= existing.statement.sequence
        {
            return Err(PlatformError::EntitlementRollback {
                product: statement.product,
                current_seq: existing.statement.sequence,
                incoming_seq: statement.sequence,
            });
        }

        let product = statement.product.clone();
        let stored = StoredEntitlement {
            signed,
            raw_payload: payload,
            statement,
            revoked_at: None,
        };
        self.entitlements.insert(product.clone(), stored);
        self.entitlements
            .get(&product)
            .ok_or_else(|| PlatformError::InvalidEntitlementField("store insert failed".to_owned()))
    }

    /// Marks every stored entitlement signed by a key revoked in `manifest_store` so it ends
    /// after billing grace (`docs/design/companion-plugins.md` §8.18).
    ///
    /// Returns the product IDs whose signing key is revoked.
    pub fn apply_manifest_revocations(
        &mut self,
        manifest_store: &ManifestStore,
        now: u64,
    ) -> Vec<String> {
        let mut affected = Vec::new();
        for (product, entry) in &mut self.entitlements {
            if manifest_store.revoked_after(&entry.signed.key_id).is_some() {
                if entry.revoked_at.is_none() {
                    entry.revoked_at = Some(now);
                }
                affected.push(product.clone());
            }
        }
        affected
    }

    /// Evaluates the current entitlement status for `product` at timestamp `now`, using
    /// `timestamp_store` to prove cloud reachability and establish an authenticated clock floor.
    pub fn evaluate(
        &self,
        product: &str,
        now: u64,
        timestamp_store: &TimestampStore,
    ) -> EntitlementStatus {
        self.evaluate_inner(product, now, None, timestamp_store)
    }

    /// Same as [`EntitlementStore::evaluate`], also checking `manifest_store` directly in case
    /// [`EntitlementStore::apply_manifest_revocations`] has not been run yet.
    pub fn evaluate_with_manifest(
        &self,
        product: &str,
        now: u64,
        manifest_store: &ManifestStore,
        timestamp_store: &TimestampStore,
    ) -> EntitlementStatus {
        self.evaluate_inner(product, now, Some(manifest_store), timestamp_store)
    }

    fn evaluate_inner(
        &self,
        product: &str,
        now: u64,
        manifest_store: Option<&ManifestStore>,
        timestamp_store: &TimestampStore,
    ) -> EntitlementStatus {
        if self.link.is_none() {
            return EntitlementStatus::NeedsCloudLink;
        }
        let Some(entry) = self.entitlements.get(product) else {
            return EntitlementStatus::NotLicensed;
        };

        let stmt = &entry.statement;
        let eval_now = timestamp_store.effective_now(now);

        // 1. Key revocation ends every statement that key signed after the capped billing grace.
        let effective_revoked_at = entry.revoked_at.or_else(|| {
            manifest_store
                .and_then(|ms| ms.revoked_after(&entry.signed.key_id))
                .map(|_| eval_now)
        });
        if let Some(revoked_at) = effective_revoked_at {
            let grace_days = u64::from(stmt.effective_billing_grace_days());
            // Never let revocation extend an already-expired entitlement past its paid period.
            let grace_start = revoked_at.min(stmt.not_after);
            let grace_end = grace_start.saturating_add(grace_days.saturating_mul(SECS_PER_DAY));
            if eval_now < grace_end {
                return EntitlementStatus::RevokedBillingGrace {
                    days_left: remaining_days_ceil(eval_now, grace_end),
                };
            }
            return EntitlementStatus::Ended {
                reason: EndedReason::KeyRevoked,
            };
        }

        // 2. Within paid period (`eval_now <= not_after`).
        if eval_now <= stmt.not_after {
            return EntitlementStatus::Licensed {
                days_left: remaining_days_ceil(eval_now, stmt.not_after),
                edition: stmt.edition.clone(),
                features: stmt.features.clone(),
                limits: stmt.limits.clone(),
            };
        }

        // 3. Past `not_after`: inspect freshest verified timestamp statement (§8.18).
        if let Some(ts) = timestamp_store.freshest()
            && ts.statement.issued > stmt.not_after
            && let Some(&ts_seq) = ts.statement.streams.get(&entry.signed.envelope.stream)
        {
            if ts_seq > stmt.sequence {
                // Cloud published a newer entitlement statement — fetch without starting grace.
                return EntitlementStatus::FetchNeeded {
                    held_seq: stmt.sequence,
                    available_seq: ts_seq,
                };
            }
            if ts_seq == stmt.sequence {
                // Proven cloud reachability after `not_after` with no renewal -> billing grace.
                let grace_days = u64::from(stmt.effective_billing_grace_days());
                let grace_end = stmt
                    .not_after
                    .saturating_add(grace_days.saturating_mul(SECS_PER_DAY));
                if eval_now < grace_end {
                    return EntitlementStatus::BillingGrace {
                        days_left: remaining_days_ceil(eval_now, grace_end),
                    };
                }
                return EntitlementStatus::Ended {
                    reason: EndedReason::BillingGraceExpired,
                };
            }
        }

        // 4. No verified timestamp after `not_after` proving non-renewal -> offline grace.
        let grace_days = u64::from(stmt.effective_offline_grace_days());
        let grace_end = stmt
            .not_after
            .saturating_add(grace_days.saturating_mul(SECS_PER_DAY));
        if eval_now < grace_end {
            EntitlementStatus::OfflineGrace {
                days_left: remaining_days_ceil(eval_now, grace_end),
            }
        } else {
            EntitlementStatus::Ended {
                reason: EndedReason::OfflineGraceExpired,
            }
        }
    }
}

const fn remaining_days_ceil(now: u64, end: u64) -> u64 {
    end.saturating_sub(now).div_ceil(SECS_PER_DAY)
}
