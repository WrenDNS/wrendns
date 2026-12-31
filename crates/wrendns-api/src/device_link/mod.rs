// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-901, API-907 (T42.2; ADR-1123, ADR-1220) - device links: one OS profile on one computer,
//! bound to one device of the registry, with a token that reads only that device's own data.
//!
//! [`rows`] is what is stored and carried between nodes, [`store`] this node's copy of it, and
//! [`ops`] the writes, which the node that takes the writes performs. [`report`] is what a linked computer
//! says of itself, which nothing here believes. [`gate`] is what a linked computer's calls go
//! through. Nothing here is on the DNS
//! path (CLU-004), and nothing here reads or changes the configuration.

pub mod api;
pub mod blocked;
pub mod gate;
pub mod keys;
pub mod ops;
pub mod report;
pub mod rows;
pub mod store;
pub mod tool;
