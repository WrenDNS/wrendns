// SPDX-License-Identifier: AGPL-3.0-or-later
//! The signed release index as the helper reads it (REQ: OPS-903, OPS-004; ADR-1124 points 3
//! and 10, design 4.4): `deploy/release/index.py`'s `releases.json`, signed with the release
//! key. Root checks the signature over the raw bytes before it parses them, and the asset's
//! hash comes from here alone (no `SHA256SUMS`). `upgrade_from`, `protocol` and `units` are
//! optional: an index without them means no limit, protocol unknown and units 1.

use std::collections::BTreeMap;

use serde::Deserialize;

use super::{Code, Refusal};

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub(crate) struct Asset {
    pub(crate) name: String,
    pub(crate) sha256: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub(crate) struct Index {
    pub(crate) channel: String,
    pub(crate) version: String,
    pub(crate) commit: String,
    pub(crate) date: String,
    #[serde(default)]
    pub(crate) notes: Option<String>,
    /// Per target triple.
    #[serde(default)]
    pub(crate) assets: BTreeMap<String, Asset>,
    /// The oldest version that may upgrade straight to this one.
    #[serde(default)]
    pub(crate) upgrade_from: Option<String>,
    /// The cluster protocol this build speaks (the plan's CLU-010 check, T43.5).
    #[serde(default)]
    pub(crate) protocol: Option<u32>,
    /// The helper-units version this build needs.
    #[serde(default)]
    pub(crate) units: Option<u32>,
}

impl Index {
    /// The units version the release needs (1 when the index does not say).
    pub(crate) fn units(&self) -> u32 {
        self.units.unwrap_or(1)
    }

    /// The asset for `target`, with a name that is one plain file name and a 64-digit hash.
    pub(crate) fn asset(&self, target: &str) -> Option<&Asset> {
        self.assets.get(target).filter(|a| {
            !a.name.is_empty()
                && a.name.len() <= 128
                && a.name != "."
                && a.name != ".."
                && a.name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                && a.sha256.len() == 64
                && a.sha256
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
    }
}

/// REQ: OPS-903 — verifies `sig` over the raw `bytes` with `key`, and only then parses them.
pub(crate) fn verified(key: &str, bytes: &[u8], sig: &[u8]) -> Result<Index, Refusal> {
    crate::selfupdate::verify_signature(key, bytes, sig).map_err(|_| {
        Refusal::new(
            Code::BadSignature,
            "the release index's signature does not verify with the release key",
        )
    })?;
    serde_json::from_slice(bytes).map_err(|_| {
        Refusal::new(
            Code::BadSignature,
            "the signed release index is not an index this build can read",
        )
    })
}
