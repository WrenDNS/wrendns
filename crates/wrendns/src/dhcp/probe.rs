// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-905 (T51.3 stage 2, ADR-1132) - the admin-press token and active probe stub.
//!
//! "Check now" (sending one DISCOVER to detect a silent server) is an exception to ADR-907 that
//! may run ONLY when an administrator presses the control. [`AdminPress`] holds a private field
//! and has one `pub(crate)` constructor, so no automated loop or `Command` handler can mint it.
//! In stage 2 (listen-only) [`run`] always answers not available; stage 3 (S3-J) wires the probe.

use std::net::Ipv4Addr;

/// Proof that an administrator pressed "Check now" on an authenticated admin route.
#[derive(Debug)]
pub(crate) struct AdminPress {
    _priv: (),
}

impl AdminPress {
    /// Mints an admin-press proof. Only the admin HTTP route may call this (T51.3 AC14).
    #[allow(dead_code)] // called by the admin check-now route in stage 3 (S3-J)
    pub(crate) const fn from_admin_route() -> Self {
        Self { _priv: () }
    }
}

/// Result of a "Check now" probe.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProbeReply {
    /// Server identifiers of any DHCPv4 servers that answered the DISCOVER.
    pub(crate) servers: Vec<Ipv4Addr>,
}

/// Stub active probe for stage 2 (listen-only sends nothing).
pub(crate) fn run(_press: AdminPress) -> Result<ProbeReply, &'static str> {
    Err("active DHCP check is not available in listen-only mode")
}
