// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917, API-906, CLU-003 (ADR-1237; design `docs/design/companion-own-names.md`) - name grants: a
//! companion sets its own DNS names after an administrator approved it with a short code, so nobody
//! makes or pastes an API token.
//!
//! - [`proof`]: the code and the signatures.
//! - [`model`]: what goes over the wire.
//! - [`discovery`]: how a companion finds WrenDNS, which anybody at home may ask (API-919).
//! - [`routes`]: the companion's routes, which need no sign-in and check each call by its signature,
//!   and the administrator's.
//!
//! The rules and the store are the node's (`crates/wrendns/src/name_grants`): only the primary decides.

pub mod discovery;
pub mod model;
pub mod proof;
pub mod routes;

/// IDs that a grant can't have: each is a word of the administrator's routes.
pub const RESERVED_IDS: &[&str] = &[
    "requests", "window", "match", "approve", "refuse", "confirm",
];
