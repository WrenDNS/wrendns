// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.9a; ADR-1118 point 4 and its notes of 2026-11-30; design
//! `docs/design/cmdb-companion.md` sections 3.1, 3.4 and 8.3) — the observation record
//! `wrendns.observation/1` and the normalisers the node and the CMDB companion share.
//!
//! The node sends what its sources read to the companion as observations; the companion matches
//! them into configuration items. Both sides normalise with this crate, so a record from an
//! external system meets exactly the rules a node's record meets:
//!
//! - [`record`]: the record ([`Observation`]), `obs_id` ([`ObsId`]) and `body_hash`
//!   ([`BodyHash`]), and the `wren_app` rules (the Wren desktop app's claimed report);
//! - [`normalise`]: serials, MACs ([`Mac`]), FQDNs and status ([`Status`]);
//! - [`lists`]: the placeholder serials and refused MAC ranges, as data;
//! - [`safe_string`]: [`SafeString`] (moved from `wrendns-config`, which re-exports it) and the
//!   DSC-015 cleaning of device-supplied strings ([`clean_text`]).
//!
//! The crate depends on no part of the node's DNS path or runtime (`tests/deps.rs`). Its public
//! items are listed in `CHANGELOG.md`.

pub mod lists;
pub mod normalise;
pub mod record;
pub mod safe_string;

pub use normalise::{
    FqdnRefused, Mac, MacRefused, SerialRefused, Status, normalise_fqdn, normalise_serial,
};
pub use record::{
    Address, BodyHash, CiCategory, Kind, NameKind, ObsId, Observation, ObservationError, Parent,
    Relation, SCHEMA, Serial, SerialRank, SerialRole, SourceSystem, StableKey,
};
pub use safe_string::{SafeString, clean_opt, clean_text};

#[cfg(test)]
mod tests;
