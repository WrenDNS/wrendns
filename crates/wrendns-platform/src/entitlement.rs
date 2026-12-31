// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906 (ADR-1121 point 17, `docs/design/companion-plugins.md` §8.18) — licensed
//! companion entitlement verifier built on the ADR-1062 platform channel.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::entitlement_set::MAX_SET_STATEMENTS;
use crate::envelope::{
    ContentEnvelope, SignedEnvelope, TenantExpectation, verify_envelope, verify_envelope_json,
};
use crate::error::PlatformError;
use crate::jcs::parse_strict_ijson;
use crate::manifest::{ManifestStore, PlatformScope, SignedTime};
use crate::timestamp::{SignedTimestamp, TENANT_STREAM_PREFIX, TenantTimestamps, TimestampStore};

/// Node hard upper bound on billing grace (7 days; `ADR-1121` point 17, Q6).
pub const MAX_BILLING_GRACE_DAYS: u32 = 7;

/// Node hard upper bound on offline grace (30 days; `ADR-1121` point 17, Q6).
pub const MAX_OFFLINE_GRACE_DAYS: u32 = 30;

/// How many earlier statements of a product are kept, for a revocation (ADR-1249 point 12).
pub const MAX_EARLIER_STATEMENTS: usize = 4;

/// A statement is deleted when its licence ended more than this many days ago (ADR-1249,
/// `spec/14` §6.9 "What the node keeps").
pub const KEPT_AFTER_END_DAYS: u32 = 90;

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
    /// Past `not_after`: the tenant's timestamp names a newer sequence, or is too old to say that
    /// there is none: fetch again. No billing grace starts, and it ends with the offline grace.
    /// Inside the paid period the state stays `Licensed`; see [`EntitlementStore::fetch_again`].
    FetchNeeded {
        held_seq: u64,
        available_seq: u64,
        days_left: u64,
    },
    /// Verified timestamp after `not_after` proved no renewal; within capped billing grace.
    BillingGrace { days_left: u64 },
    /// No verified timestamp after `not_after` (node offline); within capped offline grace.
    OfflineGrace { days_left: u64 },
    /// Signing key was revoked in manifest; within capped billing grace before ending.
    RevokedBillingGrace { days_left: u64 },
    /// The statement that counts is for other clusters: it is kept and gives no licence here.
    OtherClusters,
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
            | Self::RevokedBillingGrace { days_left }
            | Self::FetchNeeded { days_left, .. } => Some(*days_left),
            Self::Ended { .. } => Some(0),
            Self::NeedsCloudLink | Self::NotLicensed | Self::OtherClusters => None,
        }
    }

    /// The same state with another number of days left.
    fn with_days_left(mut self, days: u64) -> Self {
        if let Self::Licensed { days_left, .. }
        | Self::FetchNeeded { days_left, .. }
        | Self::BillingGrace { days_left }
        | Self::OfflineGrace { days_left }
        | Self::RevokedBillingGrace { days_left } = &mut self
        {
            *days_left = days;
        }
        self
    }

    /// Returns the API refusal code when access is denied, or `None` when permitted.
    pub const fn error_code(&self) -> Option<&'static str> {
        match self {
            Self::NeedsCloudLink => Some("companion_needs_cloud_link"),
            Self::NotLicensed | Self::OtherClusters | Self::Ended { .. } => {
                Some("companion_not_licensed")
            }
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

/// Statements of one product that a revoked key signed at or after `compromised_after`: what is
/// kept of them after they are dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DroppedStatements {
    pub key_id: String,
    pub highest_sequence: u64,
    pub compromised_after: u64,
}

/// What a revocation left behind for one product. It ends when a statement of a good key is taken.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationLimits {
    /// An earlier statement counts again since the revocation was first seen at this time.
    pub counts_again_since: Option<u64>,
    pub dropped: Vec<DroppedStatements>,
}

/// What is kept of a product's statement after its licence ended long ago and it was deleted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetiredStatement {
    pub stream: String,
    pub sequence: u64,
    pub key_id: String,
}

#[derive(Debug, Clone, Default)]
struct ProductRecord {
    /// Oldest first; the last one counts.
    history: Vec<StoredEntitlement>,
    limits: RevocationLimits,
    /// Set while `history` is empty because its statement was deleted.
    retired: Option<RetiredStatement>,
}

impl ProductRecord {
    /// REQ: CLD-912 (ADR-1249 point 12) — drops what a revoked key signed at or after
    /// `compromised_after` and notes when each revocation was first seen. Returns `true` when a
    /// revocation reaches a held statement.
    fn apply_revocations(&mut self, manifest_store: &ManifestStore, seen: u64) -> bool {
        let Some(manifest) = manifest_store.current() else {
            return false;
        };
        let counting_dropped = self.history.last().is_some_and(|entry| {
            manifest.drops(&entry.signed.key_id, entry.signed.envelope.issued)
        });
        let mut reached = false;
        let dropped = &mut self.limits.dropped;
        self.history.retain_mut(|entry| {
            let Some(compromised_after) = manifest_store.revoked_after(&entry.signed.key_id) else {
                return true;
            };
            reached = true;
            entry.revoked_at.get_or_insert(seen);
            if entry.signed.envelope.issued < compromised_after {
                return true;
            }
            let sequence = entry.statement.sequence;
            match dropped.iter_mut().find(|d| d.key_id == entry.signed.key_id) {
                Some(d) => d.highest_sequence = d.highest_sequence.max(sequence),
                None => dropped.push(DroppedStatements {
                    key_id: entry.signed.key_id.clone(),
                    highest_sequence: sequence,
                    compromised_after,
                }),
            }
            false
        });
        if counting_dropped && !self.history.is_empty() {
            self.limits.counts_again_since.get_or_insert(seen);
        }
        reached
    }

    /// REQ: CLD-912 (ADR-1249 point 12, `spec/14` §6.9 check 6) — the sequence and the stream of a
    /// new statement. What a revoked key signed never holds up a new statement of a good key.
    fn check_new(
        &self,
        signed: &SignedEnvelope,
        statement: &EntitlementStatement,
        manifest_store: &ManifestStore,
    ) -> Result<(), PlatformError> {
        let rollback = |current_seq| PlatformError::EntitlementRollback {
            product: statement.product.clone(),
            current_seq,
            incoming_seq: statement.sequence,
        };
        let older_than_revoked = |sequence, compromised_after| {
            statement.sequence <= sequence && signed.envelope.issued < compromised_after
        };
        let mut good: Option<&StoredEntitlement> = None;
        for held in &self.history {
            match manifest_store.revoked_after(&held.signed.key_id) {
                Some(compromised_after) => {
                    if older_than_revoked(held.statement.sequence, compromised_after) {
                        return Err(rollback(held.statement.sequence));
                    }
                }
                None => {
                    if good.is_none_or(|g| g.statement.sequence < held.statement.sequence) {
                        good = Some(held);
                    }
                }
            }
        }
        if let Some(d) = self
            .limits
            .dropped
            .iter()
            .find(|d| older_than_revoked(d.highest_sequence, d.compromised_after))
        {
            return Err(rollback(d.highest_sequence));
        }
        // REQ: CLD-912 — a deleted statement still holds its sequence and its stream.
        if let Some(retired) = &self.retired {
            if let Some(compromised_after) = manifest_store.revoked_after(&retired.key_id) {
                if older_than_revoked(retired.sequence, compromised_after) {
                    return Err(rollback(retired.sequence));
                }
            } else {
                if statement.sequence <= retired.sequence {
                    return Err(rollback(retired.sequence));
                }
                if signed.envelope.stream != retired.stream {
                    return Err(PlatformError::EntitlementStatementMismatch(
                        "stream differs from that of the deleted statement".to_owned(),
                    ));
                }
            }
        }
        if let Some(good) = good {
            if statement.sequence <= good.statement.sequence {
                return Err(rollback(good.statement.sequence));
            }
            if signed.envelope.stream != good.signed.envelope.stream {
                return Err(PlatformError::EntitlementStatementMismatch(
                    "stream differs from that of the held statement".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// Verified per-product entitlement store for a WrenDNS cluster (`API-906`, `ADR-1121` point 17),
/// with the tenant's timestamps (`ADR-1249`).
#[derive(Debug, Clone)]
pub struct EntitlementStore {
    link: Option<ClusterLink>,
    products: BTreeMap<String, ProductRecord>,
    timestamps: TenantTimestamps,
}

impl EntitlementStore {
    /// Creates a store bound to a linked cluster's `(node_tenant, node_cluster_id)`.
    pub fn new(node_tenant: impl Into<String>, node_cluster_id: impl Into<String>) -> Self {
        Self {
            link: Some(ClusterLink {
                tenant: node_tenant.into(),
                cluster_id: node_cluster_id.into(),
            }),
            products: BTreeMap::new(),
            timestamps: TenantTimestamps::default(),
        }
    }

    /// Creates a store representing an unlinked cluster; every entitlement check returns
    /// [`EntitlementStatus::NeedsCloudLink`] and [`EntitlementStore::apply`] refuses statements.
    pub fn new_unlinked() -> Self {
        Self {
            link: None,
            products: BTreeMap::new(),
            timestamps: TenantTimestamps::default(),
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
            self.products.clear();
            self.timestamps.clear();
        }
        self.link = Some(ClusterLink { tenant, cluster_id });
    }

    /// Clears the cluster link binding and drops stored entitlements and the tenant's timestamps
    /// (`ADR-1121` point 17).
    pub fn clear_link(&mut self) {
        self.link = None;
        self.products.clear();
        self.timestamps.clear();
    }

    /// Returns the number of products with a statement that counts.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Returns `true` when no companion entitlements are stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The statement that counts for each product, in product order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &StoredEntitlement)> {
        self.products
            .iter()
            .filter_map(|(k, v)| v.history.last().map(|e| (k.as_str(), e)))
    }

    /// Returns the statement that counts for `product`, if any.
    pub fn get(&self, product: &str) -> Option<&StoredEntitlement> {
        self.products.get(product).and_then(|r| r.history.last())
    }

    /// Every product of which something is kept, also one with no statement left.
    pub fn products(&self) -> impl Iterator<Item = &str> {
        self.products.keys().map(String::as_str)
    }

    /// The kept statements of `product`, oldest first; the last one counts.
    pub fn history(&self, product: &str) -> &[StoredEntitlement] {
        self.products
            .get(product)
            .map_or(&[], |r| r.history.as_slice())
    }

    /// What a revocation left behind for `product`.
    pub fn limits(&self, product: &str) -> Option<&RevocationLimits> {
        self.products.get(product).map(|r| &r.limits)
    }

    /// Restores [`EntitlementStore::limits`] from local state.
    pub fn restore_limits(&mut self, product: &str, limits: RevocationLimits) {
        let held = &mut self.products.entry(product.to_owned()).or_default().limits;
        held.counts_again_since = held
            .counts_again_since
            .into_iter()
            .chain(limits.counts_again_since)
            .min();
        for dropped in limits.dropped {
            if !held.dropped.contains(&dropped) {
                held.dropped.push(dropped);
            }
        }
    }

    /// REQ: CLD-912 (ADR-1249 point 12) — for local state with entries that could not be read or
    /// were refused, each named by the stream of its envelope and, when its payload says so, its
    /// product; the stream is empty when neither says where it belonged. None of the
    /// statements of a named product are kept until a set brings one: the
    /// one before must not count in its place, because the later one may have ended the licence
    /// early. An entry that matches no restored product cannot be placed, so then no restored
    /// statement is kept. What a revocation left stays.
    pub fn forget_unread(&mut self, unread: &[(String, Option<String>)]) {
        let matches = |name: &str, record: &ProductRecord, entry: &(String, Option<String>)| {
            record
                .history
                .last()
                .is_some_and(|held| held.signed.envelope.stream == entry.0)
                && entry.1.as_deref().is_none_or(|product| product == name)
        };
        let unplaced = unread.iter().any(|entry| {
            !self
                .products
                .iter()
                .any(|(name, record)| matches(name, record, entry))
        });
        for (name, record) in &mut self.products {
            if unplaced || unread.iter().any(|entry| matches(name, record, entry)) {
                record.history.clear();
            }
        }
    }

    /// REQ: CLD-912 (ADR-1249 point 21) — for a damaged entry of local state that is not a
    /// statement: none of the statements of `product` are kept, or of any product when the entry
    /// does not say which, until a set brings one. What a revocation left stays.
    pub fn forget_statements(&mut self, product: Option<&str>) {
        for (name, record) in &mut self.products {
            if product.is_none_or(|p| p == name) {
                record.history.clear();
            }
        }
    }

    /// Bounds the timestamps' streams: of those that no held statement has, only the latest stay,
    /// up to [`MAX_SET_STATEMENTS`] streams in all.
    pub(crate) fn trim_timestamps(&mut self) {
        let held: BTreeSet<&str> = self
            .products
            .values()
            .flat_map(|r| r.history.iter())
            .map(|e| e.signed.envelope.stream.as_str())
            .collect();
        self.timestamps
            .trim(MAX_SET_STATEMENTS, |stream| held.contains(stream));
    }

    /// The tenant's timestamps that are held.
    pub const fn timestamps(&self) -> &TenantTimestamps {
        &self.timestamps
    }

    /// The tenant's timestamps, for a set from the cloud link.
    pub(crate) const fn timestamps_mut(&mut self) -> &mut TenantTimestamps {
        &mut self.timestamps
    }

    /// The statement that counts for `product`, when it has this very envelope. An earlier one
    /// that was replaced is an older statement, and check 6 refuses it.
    pub(crate) fn held_envelope(
        &self,
        product: &str,
        envelope: &ContentEnvelope,
    ) -> Option<&StoredEntitlement> {
        self.get(product)
            .filter(|held| held.signed.envelope == *envelope)
    }

    /// Check 6 of `spec/14` §6.9 for a statement that is not held yet.
    pub(crate) fn check_new(
        &self,
        signed: &SignedEnvelope,
        statement: &EntitlementStatement,
        manifest_store: &ManifestStore,
    ) -> Result<(), PlatformError> {
        self.products
            .get(&statement.product)
            .map_or(Ok(()), |record| {
                record.check_new(signed, statement, manifest_store)
            })
    }

    /// Keeps a statement that passed every check: it counts now.
    pub(crate) fn keep(
        &mut self,
        signed: SignedEnvelope,
        raw_payload: Vec<u8>,
        statement: EntitlementStatement,
    ) {
        let record = self.products.entry(statement.product.clone()).or_default();
        record.history.push(StoredEntitlement {
            signed,
            raw_payload,
            statement,
            revoked_at: None,
        });
        trim(&mut record.history);
        record.limits = RevocationLimits::default();
        record.retired = None;
    }

    /// REQ: CLD-912 (`spec/14` §6.9 "What the node keeps") — deletes every statement whose licence
    /// ended more than [`KEPT_AFTER_END_DAYS`] days before `now`. The deletion is for good, so
    /// `now` is a signed time, never the node's own clock. When the one that counts is deleted, the
    /// earlier ones go with it, so that none of them counts in its place, and its stream, sequence
    /// and key ID stay. Returns the products whose counting statement was deleted.
    pub fn retire_ended(&mut self, now: u64) -> Vec<String> {
        // The latest end that a statement can have: its `not_after` and the offline grace.
        let long_ended = |entry: &StoredEntitlement| {
            let end = grace_end(
                entry.statement.not_after,
                entry.statement.effective_offline_grace_days(),
            );
            now > grace_end(end, KEPT_AFTER_END_DAYS)
        };
        let mut retired = Vec::new();
        for (product, record) in &mut self.products {
            match record.history.last() {
                Some(counting) if long_ended(counting) => {
                    record.retired = Some(RetiredStatement {
                        stream: counting.signed.envelope.stream.clone(),
                        sequence: counting.statement.sequence,
                        key_id: counting.signed.key_id.clone(),
                    });
                    record.history.clear();
                    retired.push(product.clone());
                }
                _ => record.history.retain(|entry| !long_ended(entry)),
            }
        }
        retired
    }

    /// What is kept of the deleted statement of `product`.
    pub fn retired(&self, product: &str) -> Option<&RetiredStatement> {
        self.products.get(product).and_then(|r| r.retired.as_ref())
    }

    /// Restores [`EntitlementStore::retired`] from local state.
    pub fn restore_retired(&mut self, product: &str, retired: RetiredStatement) {
        let record = self.products.entry(product.to_owned()).or_default();
        if record.history.is_empty() {
            record.retired = Some(retired);
        }
    }

    /// REQ: CLD-912 (ADR-1249 point 20) — deletes all that is held for `product`: its statements,
    /// their sequences and stream, and the timestamps of its stream, so that the next statement is
    /// taken as by a new node. A timestamp of a stream that no other product holds proves nothing
    /// and goes too. Returns `false` when nothing was held.
    pub fn clear_product(&mut self, product: &str) -> bool {
        if self.products.remove(product).is_none() {
            return false;
        }
        let kept: BTreeSet<&str> = self
            .products
            .values()
            .flat_map(|r| {
                r.history
                    .iter()
                    .map(|e| e.signed.envelope.stream.as_str())
                    .chain(r.retired.iter().map(|t| t.stream.as_str()))
            })
            .collect();
        self.timestamps.retain(|stream| kept.contains(stream));
        true
    }

    /// Takes a tenant's timestamp that arrived as strict I-JSON bytes (`ADR-1249` point 7).
    pub fn apply_timestamp_json(
        &mut self,
        raw_json: &[u8],
        manifest_store: &ManifestStore,
        now: u64,
    ) -> Result<(), PlatformError> {
        if self.link.is_none() {
            return Err(PlatformError::ClusterNotLinked);
        }
        self.timestamps.apply_json(raw_json, manifest_store, now)?;
        self.trim_timestamps();
        Ok(())
    }

    /// Restores a tenant's timestamp from local state, expired or not.
    pub fn restore_timestamp(
        &mut self,
        signed: &SignedTimestamp,
        manifest_store: &ManifestStore,
    ) -> Result<(), PlatformError> {
        if self.link.is_none() {
            return Err(PlatformError::ClusterNotLinked);
        }
        self.timestamps.restore(signed, manifest_store)?;
        self.trim_timestamps();
        Ok(())
    }

    /// The signing key and `issued` of every held statement, for the clock.
    pub fn signed_times(&self) -> impl Iterator<Item = SignedTime<'_>> {
        self.products
            .values()
            .flat_map(|r| r.history.iter())
            .map(|e| SignedTime {
                key_id: &e.signed.key_id,
                issued: e.signed.envelope.issued,
            })
    }

    /// REQ: CLD-912 (ADR-1249 point 13) — the time for licences: the later of `now` and the latest
    /// signed time among the good objects that are held. It is worked out each time, so what a
    /// revocation drops no longer counts.
    pub fn licence_now(
        &self,
        now: u64,
        manifest_store: Option<&ManifestStore>,
        public: &TimestampStore,
    ) -> u64 {
        let manifest = manifest_store.and_then(ManifestStore::current);
        let good = |t: &SignedTime<'_>| !manifest.is_some_and(|m| m.drops(t.key_id, t.issued));
        let tenant = self.timestamps.held();
        public
            .signed_time()
            .into_iter()
            .chain(tenant.iter().map(|ts| SignedTime {
                key_id: &ts.key_id,
                issued: ts.statement.issued,
            }))
            .chain(self.signed_times())
            .filter(good)
            .map(|t| t.issued)
            .chain(manifest.map(|m| m.issued))
            .fold(now, u64::max)
    }

    /// Whether the envelope of a stored statement bears a good signature of a listed key, so
    /// that its stream can be believed also when its payload can't be read.
    pub fn envelope_is_signed(signed: &SignedEnvelope, manifest_store: &ManifestStore) -> bool {
        crate::jcs::canonical_json_of(&signed.envelope).is_ok_and(|canonical| {
            manifest_store
                .verify_persisted_with_scope(
                    &signed.key_id,
                    &PlatformScope::Entitlement,
                    crate::jcs::CONTENT_DOMAIN,
                    &canonical,
                    &signed.signature,
                )
                .is_ok()
        })
    }

    /// Re-verifies and restores a previously persisted entitlement from local state.
    ///
    /// Unlike [`EntitlementStore::apply`], an expired envelope or expired manifest is permitted so
    /// billing grace, offline grace, and `Ended` states survive process restarts accurately.
    /// Cryptographic integrity (signature when the key is listed in `manifest_store`, exact
    /// payload length, constant-time SHA-256, and tenant) is always checked. Call it for the
    /// statements of a product oldest first: each is added as the one that counts, and then the
    /// revocations are applied.
    pub fn restore_stored(
        &mut self,
        signed: SignedEnvelope,
        raw_payload: Vec<u8>,
        revoked_at: Option<u64>,
        manifest_store: &ManifestStore,
        now: u64,
    ) -> Result<(), PlatformError> {
        let link = self.link.as_ref().ok_or(PlatformError::ClusterNotLinked)?;
        let env = &signed.envelope;
        if env.scope != PlatformScope::Entitlement {
            return Err(PlatformError::ScopeMismatch {
                expected: PlatformScope::Entitlement.to_string(),
                actual: env.scope.to_string(),
            });
        }
        check_stream_kind(&env.stream)?;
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

        let statement = self.check_statement(&signed, &raw_payload, None)?;
        let record = self.products.entry(statement.product.clone()).or_default();
        record.history.push(StoredEntitlement {
            signed,
            raw_payload,
            statement,
            revoked_at,
        });
        trim(&mut record.history);
        record.apply_revocations(manifest_store, now);
        Ok(())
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
        self.commit_verified_entitlement(signed, payload, expected_product, manifest_store)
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
        self.commit_verified_entitlement(signed, payload, expected_product, manifest_store)
    }

    fn check_statement(
        &self,
        signed: &SignedEnvelope,
        payload: &[u8],
        expected_product: Option<&str>,
    ) -> Result<EntitlementStatement, PlatformError> {
        let link = self.link.as_ref().ok_or(PlatformError::ClusterNotLinked)?;

        check_stream_kind(&signed.envelope.stream)?;
        let value = parse_strict_ijson(payload)?;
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
        Ok(statement)
    }

    /// A statement for other clusters is taken too: it takes the place of the held one and gives
    /// no licence on this cluster (ADR-1249 point 17). The very same envelope again is no fault
    /// and changes nothing.
    fn commit_verified_entitlement(
        &mut self,
        signed: SignedEnvelope,
        payload: Vec<u8>,
        expected_product: Option<&str>,
        manifest_store: &ManifestStore,
    ) -> Result<&StoredEntitlement, PlatformError> {
        let statement = self.check_statement(&signed, &payload, expected_product)?;
        let product = statement.product.clone();
        let envelope = signed.envelope.clone();
        if self.held_envelope(&product, &envelope).is_none() {
            self.check_new(&signed, &statement, manifest_store)?;
            self.keep(signed, payload, statement);
        }
        self.held_envelope(&product, &envelope)
            .ok_or_else(|| PlatformError::InvalidEntitlementField("store insert failed".to_owned()))
    }

    /// Applies the revocations of `manifest_store`, first seen at `now`: a statement signed at or
    /// after `compromised_after` is dropped and the one before counts again; one signed earlier
    /// ends after the billing grace (`docs/design/companion-plugins.md` §8.18, ADR-1249 point 12).
    /// The tenant's timestamps that are reached are dropped too.
    ///
    /// Returns the product IDs that a revocation reaches.
    pub fn apply_manifest_revocations(
        &mut self,
        manifest_store: &ManifestStore,
        now: u64,
    ) -> Vec<String> {
        self.timestamps.apply_manifest_revocations(manifest_store);
        let mut affected = Vec::new();
        for (product, record) in &mut self.products {
            if record.apply_revocations(manifest_store, now) {
                affected.push(product.clone());
            }
        }
        affected
    }

    /// Evaluates the current entitlement status for `product` at timestamp `now`. The proof that
    /// there is no renewal comes from the tenant's timestamps that this store holds; `public`, the
    /// public timestamp, only takes part in the lower bound of the clock.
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
        let Some(link) = &self.link else {
            return EntitlementStatus::NeedsCloudLink;
        };
        let eval_now = self.licence_now(now, manifest_store, timestamp_store);
        let Some(held) = self.products.get(product) else {
            return EntitlementStatus::NotLicensed;
        };
        // A revocation that was not applied yet counts as first seen now.
        let mut pending;
        let record = match manifest_store {
            Some(ms) => {
                pending = held.clone();
                pending.apply_revocations(ms, eval_now);
                &pending
            }
            None => held,
        };
        let Some(entry) = record.history.last() else {
            return EntitlementStatus::NotLicensed;
        };
        let status = self.judge(
            entry,
            &link.cluster_id,
            record.limits.counts_again_since,
            eval_now,
        );

        // What counts again gives a licence for no longer than its billing grace after the
        // revocation was first seen.
        let Some(since) = record.limits.counts_again_since else {
            return status;
        };
        let Some(days_left) = status.days_left().filter(|_| status.permits_access()) else {
            return status;
        };
        let end = grace_end(since, entry.statement.effective_billing_grace_days());
        if eval_now >= end {
            return EntitlementStatus::Ended {
                reason: EndedReason::KeyRevoked,
            };
        }
        status.with_days_left(days_left.min(remaining_days_ceil(eval_now, end)))
    }

    /// REQ: CLD-912 (`spec/14` §6.9 "Why it may stand alone") — whether the answer for `product`
    /// is "fetch again": the held timestamp of its stream names a newer sequence than that of the
    /// statement that counts, or it is too old to prove anything for one that counts again. When
    /// the timestamp was issued does not matter, and nor does the paid period: the state inside it
    /// stays [`EntitlementStatus::Licensed`], and this says that a set is due.
    pub fn fetch_again(&self, product: &str) -> bool {
        self.products.get(product).is_some_and(|record| {
            record.history.last().is_some_and(|entry| {
                self.sequence_to_fetch(entry, record.limits.counts_again_since)
                    .is_some()
            })
        })
    }

    /// The sequence that the held timestamp of the statement's stream names, when that means
    /// "fetch again".
    fn sequence_to_fetch(
        &self,
        entry: &StoredEntitlement,
        counts_again_since: Option<u64>,
    ) -> Option<u64> {
        let stream = &entry.signed.envelope.stream;
        let ts = self.timestamps.for_stream(stream)?;
        let &named = ts.statement.streams.get(stream)?;
        let held = entry.statement.sequence;
        // After an earlier statement counts again, only a later timestamp proves anything.
        let too_old = counts_again_since.is_some_and(|since| ts.statement.issued <= since);
        (named > held || (too_old && named == held)).then_some(named)
    }

    fn judge(
        &self,
        entry: &StoredEntitlement,
        cluster_id: &str,
        counts_again_since: Option<u64>,
        eval_now: u64,
    ) -> EntitlementStatus {
        let stmt = &entry.statement;
        let for_this_cluster = stmt
            .clusters
            .as_ref()
            .is_none_or(|clusters| clusters.iter().any(|c| c == cluster_id));
        if !for_this_cluster {
            return EntitlementStatus::OtherClusters;
        }

        // 1. A key revoked after it signed ends the licence after the capped billing grace.
        if let Some(revoked_at) = entry.revoked_at {
            // Never let revocation extend an already-expired entitlement past its paid period.
            let end = grace_end(
                revoked_at.min(stmt.not_after),
                stmt.effective_billing_grace_days(),
            );
            if eval_now < end {
                return EntitlementStatus::RevokedBillingGrace {
                    days_left: remaining_days_ceil(eval_now, end),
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
        let offline_end = grace_end(stmt.not_after, stmt.effective_offline_grace_days());

        // 3. Past `not_after`: the tenant's timestamp for this stream (§8.18).
        let stream = &entry.signed.envelope.stream;
        if let Some(available_seq) = self.sequence_to_fetch(entry, counts_again_since) {
            // "Fetch again": no billing grace, and it ends with the offline grace.
            if eval_now < offline_end {
                return EntitlementStatus::FetchNeeded {
                    held_seq: stmt.sequence,
                    available_seq,
                    days_left: remaining_days_ceil(eval_now, offline_end),
                };
            }
        } else if let Some(ts) = self.timestamps.for_stream(stream)
            && ts.statement.issued > stmt.not_after
            && ts.statement.streams.get(stream) == Some(&stmt.sequence)
        {
            // Proven cloud reachability after `not_after` with no renewal -> billing grace.
            let end = grace_end(stmt.not_after, stmt.effective_billing_grace_days());
            if eval_now < end {
                return EntitlementStatus::BillingGrace {
                    days_left: remaining_days_ceil(eval_now, end),
                };
            }
            return EntitlementStatus::Ended {
                reason: EndedReason::BillingGraceExpired,
            };
        }

        // 4. No timestamp that proves there is no renewal -> offline grace.
        if eval_now < offline_end {
            EntitlementStatus::OfflineGrace {
                days_left: remaining_days_ceil(eval_now, offline_end),
            }
        } else {
            EntitlementStatus::Ended {
                reason: EndedReason::OfflineGraceExpired,
            }
        }
    }
}

/// REQ: CLD-912 (§6.9 check 3) — a statement's stream is of the tenant's kind.
pub(crate) fn check_stream_kind(stream: &str) -> Result<(), PlatformError> {
    if stream.starts_with(TENANT_STREAM_PREFIX) {
        Ok(())
    } else {
        Err(PlatformError::EntitlementStreamKind {
            stream: stream.to_owned(),
        })
    }
}

/// Keeps the statement that counts and [`MAX_EARLIER_STATEMENTS`] before it.
fn trim(history: &mut Vec<StoredEntitlement>) {
    let over = history.len().saturating_sub(MAX_EARLIER_STATEMENTS + 1);
    history.drain(..over);
}

const fn grace_end(from: u64, days: u32) -> u64 {
    from.saturating_add((days as u64).saturating_mul(SECS_PER_DAY))
}

const fn remaining_days_ceil(now: u64, end: u64) -> u64 {
    end.saturating_sub(now).div_ceil(SECS_PER_DAY)
}
