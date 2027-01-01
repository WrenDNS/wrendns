// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-902 (T36.5, ADR-1048 points 1 and 2, ADR-1120) — the node's link to WrenDNS Cloud.
//!
//! Only the identity files ([`identity`]), the type of the cluster's cloud state ([`binding`]), the
//! node's request state ([`requests`]) and the pure parts of the link exchange ([`link`]) exist so
//! far; the linking flow, the status read and the tunnel are wired by the steps that follow, so
//! nothing here is called from the rest of the binary yet.

// REQ: CLD-902 — the identity store and link helpers; later steps wire remaining surfaces.
pub(crate) mod api;
#[allow(dead_code)]
pub(crate) mod binding;
pub(crate) mod cli;
pub(crate) mod cluster_key;
#[cfg(test)]
mod cluster_key_tests;
pub(crate) mod cluster_ops;
#[cfg(test)]
mod cluster_ops_tests;
pub(crate) mod ct_watch;
pub(crate) mod device_key_sync;
#[cfg(test)]
mod device_key_sync_tests;
pub(crate) mod entitlement_sync;
#[cfg(test)]
mod entitlement_sync_tests;
pub(crate) mod hosted_cert;
pub(crate) mod hosted_loop;
pub(crate) mod hosted_names;
#[cfg(test)]
mod hosted_tunnel_tests;
pub(crate) mod hosted_use;
#[allow(dead_code)]
pub(crate) mod identity;
#[allow(dead_code)]
pub(crate) mod link;
pub(crate) mod list_send;
#[cfg(test)]
mod list_send_tests;
pub(crate) mod own_certs;
pub(crate) mod platform;
pub(crate) mod renewal;
#[allow(dead_code)]
pub(crate) mod requests;
#[allow(dead_code)]
pub(crate) mod runtime;
pub(crate) mod sync;
pub(crate) mod sync_ops;
#[cfg(test)]
mod sync_ops_tests;
pub(crate) mod ui_at_home;
#[cfg(test)]
mod verdict_vectors;
pub(crate) mod view;
pub(crate) mod view_send;
#[cfg(test)]
mod view_send_tests;
pub(crate) mod view_source;
pub(crate) mod view_sync;
#[cfg(test)]
mod view_sync_tests;
#[cfg(test)]
mod view_tests;

#[cfg(test)]
mod binding_tests;
#[cfg(test)]
mod identity_tests;
#[cfg(test)]
mod link_tests;
#[cfg(test)]
mod link_vectors;
#[cfg(test)]
mod platform_tests;
#[cfg(test)]
mod renewal_tests;
#[cfg(test)]
mod runtime_tests;
