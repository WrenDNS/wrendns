// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-902 (T36.5, ADR-1048 points 1 and 2) — the node's link to WrenDNS Cloud.
//!
//! Only the identity files exist so far ([`identity`]); the linking flow, the status read and the
//! tunnel are wired by the steps that follow, so nothing here is called from the rest of the
//! binary yet.

// REQ: CLD-902 — B2 builds the identity store with no caller; B3 to B5 wire it.
#[allow(dead_code)]
pub(crate) mod identity;
#[cfg(test)]
mod identity_tests;
