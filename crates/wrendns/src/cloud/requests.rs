// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-902 (T36.5; ADR-1120 point 3) — `<data_dir>/cloud/requests.json`, the node's own pending
//! request state: "its unanswered up requests (the `request_id`, the frame's bytes, when first and
//! last sent), a `Disconnect` that waits for the broker's confirmation (with its reason and since
//! when), and the SHA-256 of each enrolment token it has used, and, on a replica, a 'slug moved'
//! marker not yet delivered to the primary". Only the type and the atomic read and write exist
//! here; the later steps fill it. It is node-local, like the key.

use serde::{Deserialize, Serialize};

/// The one format number of `requests.json`.
pub(crate) const FILE_FORMAT: u32 = 1;

/// An up request not yet answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PendingRequest {
    /// The 16-byte `request_id`, lowercase hexadecimal.
    pub request_id: String,
    /// The frame's bytes, base64.
    pub frame: String,
    pub first_sent_unix: u64,
    pub last_sent_unix: u64,
}

/// A `Disconnect` that waits for the broker's confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PendingDisconnect {
    /// `leave` or `unlink`.
    pub reason: String,
    pub since_unix: u64,
}

/// A "slug moved" marker a replica has not yet delivered to the primary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SlugMovedMarker {
    pub since_unix: u64,
}

/// The file's content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Requests {
    pub format: u32,
    #[serde(default)]
    pub pending: Vec<PendingRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disconnect: Option<PendingDisconnect>,
    /// SHA-256 of each enrolment token the node has used, lowercase hexadecimal.
    #[serde(default)]
    pub used_tokens: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug_moved: Option<SlugMovedMarker>,
}

impl Default for Requests {
    fn default() -> Self {
        Self {
            format: FILE_FORMAT,
            pending: Vec::new(),
            disconnect: None,
            used_tokens: Vec::new(),
            slug_moved: None,
        }
    }
}

impl Requests {
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if self.format == FILE_FORMAT {
            Ok(())
        } else {
            Err("unknown request state format")
        }
    }
}
