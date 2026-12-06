// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-912 (ADR-1062 point 2) — hourly signed timestamp freshness role and authenticated
//! clock floor.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::envelope::ContentStore;
use crate::error::PlatformError;
use crate::jcs::{TIMESTAMP_DOMAIN, canonical_json, canonical_json_of, parse_strict_ijson};
use crate::manifest::{ManifestStore, PlatformScope};

/// Maximum permitted lifetime of a timestamp statement: 24 hours (`ADR-1062` point 2).
pub const MAX_TIMESTAMP_LIFETIME_SECS: u64 = 24 * 3_600;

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

/// Verifier and store for the freshest verified [`SignedTimestamp`] and authenticated clock floor.
#[derive(Debug, Clone, Default)]
pub struct TimestampStore {
    freshest: Option<SignedTimestamp>,
    clock_floor: Option<u64>,
}

impl TimestampStore {
    /// Creates an empty [`TimestampStore`].
    pub const fn new() -> Self {
        Self {
            freshest: None,
            clock_floor: None,
        }
    }

    /// Returns the freshest verified [`SignedTimestamp`], if any.
    pub const fn freshest(&self) -> Option<&SignedTimestamp> {
        self.freshest.as_ref()
    }

    /// Returns the highest authenticated `issued` timestamp the node has seen (`ADR-1061` point 5,
    /// `ADR-1062` point 2).
    pub const fn clock_lower_bound(&self) -> Option<u64> {
        self.clock_floor
    }

    /// Clamps `system_now` so it is never earlier than [`TimestampStore::clock_lower_bound`].
    pub fn effective_now(&self, system_now: u64) -> u64 {
        self.clock_floor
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
        let value = parse_strict_ijson(raw_json)?;
        let raw_statement = value
            .as_object()
            .and_then(|obj| obj.get("statement"))
            .ok_or_else(|| PlatformError::JsonParse("missing 'statement' object".to_owned()))?;
        let canonical = canonical_json(raw_statement)?;
        let signed: SignedTimestamp =
            serde_json::from_value(value).map_err(|e| PlatformError::JsonParse(e.to_string()))?;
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
        // 1. Verify signature under a non-revoked manifest key holding `PlatformScope::Timestamp`.
        manifest_store.verify_with_scope(
            &signed.key_id,
            &PlatformScope::Timestamp,
            TIMESTAMP_DOMAIN,
            canonical_statement,
            &signed.signature,
            now,
        )?;

        let stmt = &signed.statement;

        // 2. Enforce validity window and 24-hour maximum lifetime.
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
        if now >= stmt.expires {
            return Err(PlatformError::TimestampExpiredOnArrival {
                expires: stmt.expires,
                now,
            });
        }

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

        self.clock_floor = Some(
            self.clock_floor
                .map_or(stmt.issued, |floor| floor.max(stmt.issued)),
        );
        self.freshest = Some(signed);
        Ok(())
    }

    /// Restores a previously persisted [`SignedTimestamp`] and authenticated clock floor from
    /// local state (`ADR-1062` point 2).
    ///
    /// Re-verifies the timestamp signature against `manifest_store` at `statement.issued` without
    /// rejecting an already-expired timestamp so `platform_stale` persists across restarts. If the
    /// signing key has since been revoked (`issued >= compromised_after`), `freshest` is dropped
    /// while preserving `clock_floor`.
    pub fn restore_persisted(
        &mut self,
        freshest: Option<SignedTimestamp>,
        clock_floor: Option<u64>,
        manifest_store: &ManifestStore,
    ) -> Result<(), PlatformError> {
        if let Some(floor) = clock_floor {
            self.clock_floor = Some(self.clock_floor.map_or(floor, |cur| cur.max(floor)));
        }
        let Some(signed) = freshest else {
            return Ok(());
        };
        let stmt = &signed.statement;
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
        let manifest = manifest_store
            .current()
            .ok_or(PlatformError::ManifestMissing)?;
        if manifest_store
            .revoked_after(&signed.key_id)
            .is_some_and(|compromised_after| stmt.issued >= compromised_after)
        {
            self.freshest = None;
            return Ok(());
        }
        if manifest.keys.iter().any(|k| k.id == signed.key_id) {
            let canonical = canonical_json_of(stmt)?;
            manifest_store.verify_persisted_with_scope(
                &signed.key_id,
                &PlatformScope::Timestamp,
                TIMESTAMP_DOMAIN,
                &canonical,
                &signed.signature,
            )?;
        }
        self.clock_floor = Some(
            self.clock_floor
                .map_or(stmt.issued, |floor| floor.max(stmt.issued)),
        );
        self.freshest = Some(signed);
        Ok(())
    }

    /// Drops the held timestamp if its signing key was revoked in `manifest_store` with
    /// `issued >= compromised_after`. Returns `true` if a held timestamp was dropped.
    pub fn apply_manifest_revocations(&mut self, manifest_store: &ManifestStore) -> bool {
        let should_drop = self.freshest.as_ref().is_some_and(|ts| {
            manifest_store
                .revoked_after(&ts.key_id)
                .is_some_and(|compromised_after| ts.statement.issued >= compromised_after)
        });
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
