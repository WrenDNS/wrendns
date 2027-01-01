// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-912 (ADR-1062 point 2) — hourly signed timestamp freshness role and authenticated
//! clock floor.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::envelope::ContentStore;
use crate::error::PlatformError;
use crate::jcs::{TIMESTAMP_DOMAIN, canonical_json, canonical_json_of, parse_strict_ijson};
use crate::manifest::{ManifestStore, PlatformScope, SignedTime};

/// Maximum permitted lifetime of a timestamp statement: 24 hours (`ADR-1062` point 2).
pub const MAX_TIMESTAMP_LIFETIME_SECS: u64 = 24 * 3_600;

/// The start of every stream name in a tenant's timestamp, and of none in a public one.
pub const TENANT_STREAM_PREFIX: &str = "entitlement:";

/// Hourly freshness statement signed by the platform `timestamp` key (`ADR-1062` point 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimestampStatement {
    pub manifest_seq: u64,
    pub streams: BTreeMap<String, u64>,
    pub issued: u64,
    pub expires: u64,
}

/// Signed wrapper around a [`TimestampStatement`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTimestamp {
    pub statement: TimestampStatement,
    pub key_id: String,
    pub signature: String,
}

/// Specific reason the platform channel is considered stale (`platform_stale`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StaleReason {
    /// No verified timestamp statement has been received yet.
    NoTimestamp,
    /// The freshest verified timestamp statement has expired (withheld >= 24h).
    TimestampExpired { expired_at: u64, now: u64 },
    /// The node's held key manifest sequence lags behind the timestamp's `manifest_seq`.
    ManifestLagging { held: Option<u64>, expected: u64 },
    /// A content stream lags behind the sequence named in the timestamp statement.
    StreamLagging {
        stream: String,
        held: Option<u64>,
        expected: u64,
    },
}

/// Freshness assessment of the platform channel (`ADR-1062` point 2, T36.18 AC 8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FreshnessStatus {
    /// Timestamp is current and held manifest/streams match or exceed it.
    Fresh,
    /// Platform view is stale; raises degraded health reason `platform_stale`.
    Stale(StaleReason),
}

impl FreshnessStatus {
    /// Returns `true` when the platform channel is stale.
    pub const fn is_stale(&self) -> bool {
        matches!(self, Self::Stale(_))
    }

    /// Returns `Some("platform_stale")` when stale, or `None` when fresh.
    pub const fn health_reason(&self) -> Option<&'static str> {
        match self {
            Self::Fresh => None,
            Self::Stale(_) => Some("platform_stale"),
        }
    }
}

/// Verifier and store for the freshest verified public [`SignedTimestamp`].
///
/// The lower bound for the clock is not stored: it is the `issued` of the timestamp that is held,
/// so it goes with a timestamp that a revocation drops (ADR-1249 point 13).
#[derive(Debug, Clone, Default)]
pub struct TimestampStore {
    freshest: Option<SignedTimestamp>,
}

impl TimestampStore {
    /// Creates an empty [`TimestampStore`].
    pub const fn new() -> Self {
        Self { freshest: None }
    }

    /// Returns the freshest verified [`SignedTimestamp`], if any.
    pub const fn freshest(&self) -> Option<&SignedTimestamp> {
        self.freshest.as_ref()
    }

    /// The signed time of the held timestamp (`ADR-1061` point 5, `ADR-1062` point 2).
    pub fn clock_lower_bound(&self) -> Option<u64> {
        self.freshest.as_ref().map(|ts| ts.statement.issued)
    }

    /// The held timestamp as far as the clock goes.
    pub fn signed_time(&self) -> Option<SignedTime<'_>> {
        self.freshest.as_ref().map(|ts| SignedTime {
            key_id: &ts.key_id,
            issued: ts.statement.issued,
        })
    }

    /// Clamps `system_now` so it is never earlier than [`TimestampStore::clock_lower_bound`].
    pub fn effective_now(&self, system_now: u64) -> u64 {
        self.clock_lower_bound()
            .map_or(system_now, |floor| system_now.max(floor))
    }

    /// Returns the sequence number named for `stream` in the freshest timestamp, if any.
    pub fn stream_seq(&self, stream: &str) -> Option<u64> {
        self.freshest
            .as_ref()
            .and_then(|ts| ts.statement.streams.get(stream).copied())
    }

    /// Verifies and stores a [`SignedTimestamp`] parsed from strict I-JSON bytes.
    pub fn apply_json(
        &mut self,
        raw_json: &[u8],
        manifest_store: &ManifestStore,
        now: u64,
    ) -> Result<(), PlatformError> {
        let (signed, canonical) = parse_signed(raw_json)?;
        self.apply_with_canonical(signed, &canonical, manifest_store, now)
    }

    /// Verifies and stores a typed [`SignedTimestamp`].
    pub fn apply(
        &mut self,
        signed: SignedTimestamp,
        manifest_store: &ManifestStore,
        now: u64,
    ) -> Result<(), PlatformError> {
        let canonical = canonical_json_of(&signed.statement)?;
        self.apply_with_canonical(signed, &canonical, manifest_store, now)
    }

    fn apply_with_canonical(
        &mut self,
        signed: SignedTimestamp,
        canonical_statement: &[u8],
        manifest_store: &ManifestStore,
        now: u64,
    ) -> Result<(), PlatformError> {
        // 1 and 2. Signature, validity window, 24-hour maximum lifetime.
        verify_arriving(&signed, canonical_statement, manifest_store, now)?;
        refuse_tenant_streams(&signed.statement)?;
        let stmt = &signed.statement;

        // 3. Enforce monotonic timestamp issuance and non-regressing manifest_seq.
        if let Some(cur) = &self.freshest
            && (stmt.issued <= cur.statement.issued
                || stmt.manifest_seq < cur.statement.manifest_seq)
        {
            return Err(PlatformError::TimestampRollback {
                current_issued: cur.statement.issued,
                incoming_issued: stmt.issued,
                current_manifest_seq: cur.statement.manifest_seq,
                incoming_manifest_seq: stmt.manifest_seq,
            });
        }

        self.freshest = Some(signed);
        Ok(())
    }

    /// Restores a previously persisted [`SignedTimestamp`] from
    /// local state (`ADR-1062` point 2).
    ///
    /// Re-verifies the timestamp signature against `manifest_store` at `statement.issued` without
    /// rejecting an already-expired timestamp so `platform_stale` persists across restarts. If the
    /// signing key has since been revoked (`issued >= compromised_after`), `freshest` is dropped.
    pub fn restore_persisted(
        &mut self,
        freshest: Option<SignedTimestamp>,
        manifest_store: &ManifestStore,
    ) -> Result<(), PlatformError> {
        let Some(signed) = freshest else {
            return Ok(());
        };
        if !verify_stored(&signed, manifest_store)? {
            self.freshest = None;
            return Ok(());
        }
        refuse_tenant_streams(&signed.statement)?;
        self.freshest = Some(signed);
        Ok(())
    }

    /// Drops the held timestamp if its signing key was revoked in `manifest_store` with
    /// `issued >= compromised_after`. Returns `true` if a held timestamp was dropped.
    pub fn apply_manifest_revocations(&mut self, manifest_store: &ManifestStore) -> bool {
        let should_drop = self
            .freshest
            .as_ref()
            .is_some_and(|ts| dropped_by(manifest_store, ts));
        if should_drop {
            self.freshest = None;
            true
        } else {
            false
        }
    }

    /// Evaluates platform freshness against all streams listed in the freshest timestamp statement.
    pub fn check_freshness(
        &self,
        held_manifest_seq: Option<u64>,
        held_streams: &BTreeMap<String, u64>,
        now: u64,
    ) -> FreshnessStatus {
        let Some(ts) = &self.freshest else {
            return FreshnessStatus::Stale(StaleReason::NoTimestamp);
        };
        let eval_now = self.effective_now(now);
        if eval_now >= ts.statement.expires {
            return FreshnessStatus::Stale(StaleReason::TimestampExpired {
                expired_at: ts.statement.expires,
                now: eval_now,
            });
        }
        if held_manifest_seq.is_none_or(|seq| seq < ts.statement.manifest_seq) {
            return FreshnessStatus::Stale(StaleReason::ManifestLagging {
                held: held_manifest_seq,
                expected: ts.statement.manifest_seq,
            });
        }
        for (stream, &expected) in &ts.statement.streams {
            let held = held_streams.get(stream).copied();
            if held.is_none_or(|seq| seq < expected) {
                return FreshnessStatus::Stale(StaleReason::StreamLagging {
                    stream: stream.clone(),
                    held,
                    expected,
                });
            }
        }
        FreshnessStatus::Fresh
    }

    /// Evaluates platform freshness checking only the streams named in `tracked_streams`.
    pub fn check_freshness_for_streams(
        &self,
        held_manifest_seq: Option<u64>,
        held_streams: &BTreeMap<String, u64>,
        tracked_streams: &[&str],
        now: u64,
    ) -> FreshnessStatus {
        let Some(ts) = &self.freshest else {
            return FreshnessStatus::Stale(StaleReason::NoTimestamp);
        };
        let eval_now = self.effective_now(now);
        if eval_now >= ts.statement.expires {
            return FreshnessStatus::Stale(StaleReason::TimestampExpired {
                expired_at: ts.statement.expires,
                now: eval_now,
            });
        }
        if held_manifest_seq.is_none_or(|seq| seq < ts.statement.manifest_seq) {
            return FreshnessStatus::Stale(StaleReason::ManifestLagging {
                held: held_manifest_seq,
                expected: ts.statement.manifest_seq,
            });
        }
        for &stream in tracked_streams {
            if let Some(&expected) = ts.statement.streams.get(stream) {
                let held = held_streams.get(stream).copied();
                if held.is_none_or(|seq| seq < expected) {
                    return FreshnessStatus::Stale(StaleReason::StreamLagging {
                        stream: stream.to_owned(),
                        held,
                        expected,
                    });
                }
            }
        }
        FreshnessStatus::Fresh
    }

    /// Convenience freshness check directly against a [`ManifestStore`] and [`ContentStore`].
    pub fn check_stores(
        &self,
        manifest_store: &ManifestStore,
        content_store: &ContentStore,
        now: u64,
    ) -> FreshnessStatus {
        let held_streams = content_store.active_stream_seqs();
        self.check_freshness(manifest_store.current_seq(), &held_streams, now)
    }
}

/// Strict I-JSON bytes to a [`SignedTimestamp`] and the canonical form of its statement.
fn parse_signed(raw_json: &[u8]) -> Result<(SignedTimestamp, Vec<u8>), PlatformError> {
    let value = parse_strict_ijson(raw_json)?;
    let raw_statement = value
        .as_object()
        .and_then(|obj| obj.get("statement"))
        .ok_or_else(|| PlatformError::JsonParse("missing 'statement' object".to_owned()))?;
    let canonical = canonical_json(raw_statement)?;
    let signed =
        serde_json::from_value(value).map_err(|e| PlatformError::JsonParse(e.to_string()))?;
    Ok((signed, canonical))
}

fn check_window(stmt: &TimestampStatement) -> Result<(), PlatformError> {
    if stmt.expires <= stmt.issued {
        return Err(PlatformError::InvalidValidityWindow {
            start: stmt.issued,
            end: stmt.expires,
        });
    }
    let lifetime = stmt.expires - stmt.issued;
    if lifetime > MAX_TIMESTAMP_LIFETIME_SECS {
        return Err(PlatformError::TimestampLifetimeExceeded {
            lifetime_secs: lifetime,
            max_secs: MAX_TIMESTAMP_LIFETIME_SECS,
        });
    }
    Ok(())
}

/// The checks of a timestamp that arrives. `issued` may be ahead of `now`: the signed time is the
/// lower bound for the clock, not the other way round.
fn verify_arriving(
    signed: &SignedTimestamp,
    canonical_statement: &[u8],
    manifest_store: &ManifestStore,
    now: u64,
) -> Result<(), PlatformError> {
    manifest_store.verify_with_scope(
        &signed.key_id,
        &PlatformScope::Timestamp,
        TIMESTAMP_DOMAIN,
        canonical_statement,
        &signed.signature,
        now,
    )?;
    check_window(&signed.statement)?;
    if now >= signed.statement.expires {
        return Err(PlatformError::TimestampExpiredOnArrival {
            expires: signed.statement.expires,
            now,
        });
    }
    Ok(())
}

fn dropped_by(manifest_store: &ManifestStore, ts: &SignedTimestamp) -> bool {
    manifest_store
        .current()
        .is_some_and(|m| m.drops(&ts.key_id, ts.statement.issued))
}

/// Checks a timestamp from local state. `Ok(false)` when a revocation drops it.
fn verify_stored(
    signed: &SignedTimestamp,
    manifest_store: &ManifestStore,
) -> Result<bool, PlatformError> {
    check_window(&signed.statement)?;
    let manifest = manifest_store
        .current()
        .ok_or(PlatformError::ManifestMissing)?;
    if dropped_by(manifest_store, signed) {
        return Ok(false);
    }
    if manifest.keys.iter().any(|k| k.id == signed.key_id) {
        let canonical = canonical_json_of(&signed.statement)?;
        manifest_store.verify_persisted_with_scope(
            &signed.key_id,
            &PlatformScope::Timestamp,
            TIMESTAMP_DOMAIN,
            &canonical,
            &signed.signature,
        )?;
    }
    Ok(true)
}

/// REQ: CLD-912 (ADR-1249 point 7) — a public timestamp names no tenant stream.
fn refuse_tenant_streams(stmt: &TimestampStatement) -> Result<(), PlatformError> {
    match stmt
        .streams
        .keys()
        .find(|s| s.starts_with(TENANT_STREAM_PREFIX))
    {
        Some(stream) => Err(PlatformError::TimestampStreamKind {
            stream: stream.clone(),
        }),
        None => Ok(()),
    }
}

/// REQ: CLD-912 (ADR-1249 point 7) — a tenant's timestamp names at least one stream, and only
/// tenant streams.
fn require_tenant_streams(stmt: &TimestampStatement) -> Result<(), PlatformError> {
    if stmt.streams.is_empty() {
        return Err(PlatformError::TimestampStreamKind {
            stream: String::new(),
        });
    }
    match stmt
        .streams
        .keys()
        .find(|s| !s.starts_with(TENANT_STREAM_PREFIX))
    {
        Some(stream) => Err(PlatformError::TimestampStreamKind {
            stream: stream.clone(),
        }),
        None => Ok(()),
    }
}

/// REQ: CLD-912 (ADR-1249 points 7 and 11) — the tenant's timestamps: for each stream the latest
/// one that names it. Apart from the public timestamp, so it never raises `platform_stale`.
#[derive(Debug, Clone, Default)]
pub struct TenantTimestamps {
    /// The streams of one timestamp share its one copy.
    by_stream: BTreeMap<String, Arc<SignedTimestamp>>,
}

impl TenantTimestamps {
    /// The timestamp that the node uses for `stream`.
    pub fn for_stream(&self, stream: &str) -> Option<&SignedTimestamp> {
        self.by_stream.get(stream).map(Arc::as_ref)
    }

    /// Every held timestamp once, in the order of its `issued`.
    pub fn held(&self) -> Vec<&SignedTimestamp> {
        let mut all: Vec<&SignedTimestamp> = self.by_stream.values().map(Arc::as_ref).collect();
        all.sort_by_key(|ts| ts.statement.issued);
        all.dedup_by_key(|ts| ts.statement.issued);
        all
    }

    /// The latest signed time that is held.
    pub fn latest_issued(&self) -> Option<u64> {
        self.by_stream.values().map(|ts| ts.statement.issued).max()
    }

    pub fn clear(&mut self) {
        self.by_stream.clear();
    }

    /// Keeps the streams that `kept` names.
    pub(crate) fn retain(&mut self, kept: impl Fn(&str) -> bool) {
        self.by_stream.retain(|stream, _| kept(stream));
    }

    /// Gives the held copy of `statement` to each of its streams that has no timestamp, as after
    /// one product was cleared. A stream that has one stays as it is.
    pub(crate) fn fill(&mut self, statement: &TimestampStatement) {
        let Some(held) = self
            .by_stream
            .values()
            .find(|ts| ts.statement == *statement)
            .map(Arc::clone)
        else {
            return;
        };
        for stream in statement.streams.keys() {
            self.by_stream
                .entry(stream.clone())
                .or_insert_with(|| Arc::clone(&held));
        }
    }

    /// The number of streams that have a timestamp.
    pub(crate) fn streams_len(&self) -> usize {
        self.by_stream.len()
    }

    /// Takes a timestamp that arrived as strict I-JSON bytes.
    pub fn apply_json(
        &mut self,
        raw_json: &[u8],
        manifest_store: &ManifestStore,
        now: u64,
    ) -> Result<(), PlatformError> {
        let (signed, canonical) = parse_signed(raw_json)?;
        // The very same statement again is no fault and changes nothing.
        if self.holds(&signed.statement) {
            return Ok(());
        }
        self.apply_new(&signed, &canonical, manifest_store, now)
    }

    /// Whether this very statement is held.
    pub(crate) fn holds(&self, statement: &TimestampStatement) -> bool {
        self.by_stream
            .values()
            .any(|held| held.statement == *statement)
    }

    /// The checks of a timestamp that is not held yet, in the order of `spec/14` §6.9.
    pub(crate) fn apply_new(
        &mut self,
        signed: &SignedTimestamp,
        canonical: &[u8],
        manifest_store: &ManifestStore,
        now: u64,
    ) -> Result<(), PlatformError> {
        require_tenant_streams(&signed.statement)?;
        verify_arriving(signed, canonical, manifest_store, now)?;

        // It does not go back, measured against all that are held.
        let latest_issued = self.latest_issued().unwrap_or(0);
        let manifest_seq = self
            .by_stream
            .values()
            .map(|ts| ts.statement.manifest_seq)
            .max()
            .unwrap_or(0);
        if !self.by_stream.is_empty()
            && (signed.statement.issued <= latest_issued
                || signed.statement.manifest_seq < manifest_seq)
        {
            return Err(PlatformError::TimestampRollback {
                current_issued: latest_issued,
                incoming_issued: signed.statement.issued,
                current_manifest_seq: manifest_seq,
                incoming_manifest_seq: signed.statement.manifest_seq,
            });
        }
        self.adopt(signed);
        Ok(())
    }

    /// Restores one timestamp from local state, expired or not. One that a revocation drops is
    /// left out.
    pub fn restore(
        &mut self,
        signed: &SignedTimestamp,
        manifest_store: &ManifestStore,
    ) -> Result<(), PlatformError> {
        if verify_stored(signed, manifest_store)? {
            require_tenant_streams(&signed.statement)?;
            self.adopt(signed);
        }
        Ok(())
    }

    /// Takes `signed` for each stream where it has no smaller number than the held one and is not
    /// older.
    fn adopt(&mut self, signed: &SignedTimestamp) {
        let shared = Arc::new(signed.clone());
        for (stream, &seq) in &signed.statement.streams {
            let keep = self.by_stream.get(stream).is_some_and(|held| {
                held.statement.issued > signed.statement.issued
                    || held.statement.streams.get(stream).is_some_and(|&h| h > seq)
            });
            if !keep {
                self.by_stream.insert(stream.clone(), Arc::clone(&shared));
            }
        }
    }

    /// Keeps at most `max` streams where it can: of the streams that `used` does not name, the
    /// ones with the oldest timestamp go first. A named stream always stays.
    pub(crate) fn trim(&mut self, max: usize, used: impl Fn(&str) -> bool) {
        let over = self.by_stream.len().saturating_sub(max);
        if over == 0 {
            return;
        }
        let mut unused: Vec<(u64, String)> = self
            .by_stream
            .iter()
            .filter(|(stream, _)| !used(stream))
            .map(|(stream, ts)| (ts.statement.issued, stream.clone()))
            .collect();
        unused.sort_unstable();
        for (_, stream) in unused.into_iter().take(over) {
            self.by_stream.remove(&stream);
        }
    }

    /// Drops the timestamps that a revocation reaches. Returns `true` if one was dropped.
    pub fn apply_manifest_revocations(&mut self, manifest_store: &ManifestStore) -> bool {
        let before = self.by_stream.len();
        self.by_stream
            .retain(|_, ts| !dropped_by(manifest_store, ts));
        self.by_stream.len() != before
    }
}
