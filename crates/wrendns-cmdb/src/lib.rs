// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918, DSC-920 (T31.11a; ADR-1118; design `docs/design/cmdb-companion.md`) - the CMDB
//! companion's core: the store, the ingest with the window rule, the pull loop, the identity
//! tables, the rebuild, and the API's first routes (T31.11a); the import of a node's CMDB, the
//! encrypted backup and the real sign-in through the node (T31.11b). Matching beyond the
//! crosswalk hit, the review queue and the pages are T31.12's; the image, the health check and
//! the first pages (the UI's second entry, [`ui`]) are T31.11c's.
//!
//! The companion links `wrendns-observation` and `wrendns-sqlite` and nothing of the node's DNS
//! path or runtime (`tests/deps.rs`).

pub mod alerts;
pub mod api;
pub mod api_cmdb;
pub mod backup;
pub mod catalog;
pub mod client;
pub mod config;
pub mod health;
pub mod http;
pub mod https;
pub mod identity;
pub mod import;
pub mod ingest;
pub mod macd;
pub mod matching;
pub mod mcp;
pub mod node_import;
pub mod openapi;
pub mod plans;
pub mod pull;
pub mod queries;
pub mod rebuild;
pub mod resolve;
pub mod review;
pub mod signin;
pub mod store;
pub mod tls;
pub mod transport;
pub mod ui;

/// Unix milliseconds now.
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod t31_16_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_11b;
#[cfg(test)]
mod tests_11b_signin;
#[cfg(test)]
mod tests_11c;
#[cfg(test)]
mod tests_12;
#[cfg(test)]
mod tests_14;
#[cfg(test)]
mod tests_15;
#[cfg(test)]
mod tests_9c;
#[cfg(test)]
mod tests_paired_pull;
#[cfg(test)]
mod tests_tls;
#[cfg(test)]
mod tests_token_refusal;
