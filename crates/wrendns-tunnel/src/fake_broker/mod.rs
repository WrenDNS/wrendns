// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 — the fake broker (spec/14 §14.5): the broker's side of the protocol, for tests
//! only. It is compiled under `cfg(test)` and, for the e2e build, the `fake-broker` feature; no
//! release build contains it.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    missing_debug_implementations
)]

pub mod fixture;
pub mod pki;
pub mod server;
pub mod wire;
