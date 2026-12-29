// SPDX-License-Identifier: AGPL-3.0-or-later
//! The pure DHCP library of `docs/design/dhcp.md` (ADR-1132).
//!
//! REQ: OPS-008. It holds the types the lease store, the rule transitions and the node share
//! ([`types`], [`status`], [`control`]), the wire code ([`wire`]) and the rule transitions
//! ([`rules`]). It links no async runtime, no `wrendns-*` crate and no third-party crate: it opens
//! no socket, starts no thread and reads no clock, so the simulator (`wrendns-dhcp-sim`) and the
//! node call the same functions.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)
)]

pub mod control;
pub mod rules;
pub mod status;
pub mod types;
pub mod wire;
pub mod wire6;
