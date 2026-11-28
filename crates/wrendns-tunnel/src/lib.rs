// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (T36.4, ADR-1047, ADR-1048, ADR-1099, ADR-1117) — the node's outbound tunnel to
//! WrenDNS Cloud and the protocol it speaks (`spec/14-cloud-protocol.md`).
//!
//! The tunnel runs on its own tasks with bounded queues and shares no lock with the DNS path:
//! nothing that answers a query reads this crate's state or waits on it (CLU-004, spec/14 §12.5).
//! Every byte from the broker is untrusted input: bounded reads, and a bad one is a counted
//! refusal or a `Close`, never a panic.

pub mod backoff;
pub mod client;
pub mod conn;
pub mod frame;
pub mod proto;
pub mod relay;
mod special;
pub mod status;
mod streams;
pub mod tls;

#[cfg(any(test, feature = "fake-broker"))]
pub mod fake_broker;

#[cfg(test)]
mod rollover_vectors;
#[cfg(test)]
mod tests_blob;
#[cfg(test)]
mod tests_close;
#[cfg(test)]
mod tests_relay;
#[cfg(test)]
mod tests_session;
#[cfg(test)]
mod tests_support;
#[cfg(test)]
mod tls_tests;
#[cfg(test)]
mod vectors;
