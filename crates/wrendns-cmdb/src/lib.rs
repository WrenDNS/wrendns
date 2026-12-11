// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918, DSC-920 (T31.11a; ADR-1118; design `docs/design/cmdb-companion.md`) - the CMDB
//! companion's core: the store, the ingest with the window rule, the pull loop, the identity
//! tables, the rebuild, and the API's first routes. Matching beyond the crosswalk hit, the
//! review queue and the pages are T31.12's; the node's CMDB import, the backup and the real
//! sign-in are T31.11b's; the image and the UI entry are T31.11c's.
//!
//! The companion links `wrendns-observation` and `wrendns-sqlite` and nothing of the node's DNS
//! path or runtime (`tests/deps.rs`).

pub mod api;
pub mod client;
pub mod config;
pub mod http;
pub mod identity;
pub mod import;
pub mod ingest;
pub mod pull;
pub mod rebuild;
pub mod store;

/// Unix milliseconds now.
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests;
