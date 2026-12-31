// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (T36.4, ADR-1047, ADR-1048, ADR-1099, ADR-1117) — the node's outbound tunnel to
//! WrenDNS Cloud and the protocol it speaks (`spec/14-cloud-protocol.md`).
//!
//! The tunnel runs on its own tasks with bounded queues and shares no lock with the DNS path:
//! nothing that answers a query reads this crate's state or waits on it (CLU-004, spec/14 §12.5).
//! Every byte from the broker is untrusted input: bounded reads, and a bad one is a counted
//! refusal or a `Close`, never a panic.

// Style lints that fight the shape of a protocol state machine: long handlers that read top to
// bottom, `Result<_, ()>` for "refused" outcomes the caller only counts, and generated tables.
#![allow(
    clippy::collapsible_if,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::many_single_char_names,
    clippy::result_unit_err,
    clippy::doc_markdown,
    clippy::should_implement_trait,
    clippy::needless_pass_by_value,
    clippy::unreadable_literal,
    clippy::duration_suboptimal_units,
    clippy::struct_excessive_bools,
    clippy::type_complexity,
    clippy::unused_async,
    clippy::unused_async_trait_impl,
    clippy::if_same_then_else,
    clippy::single_match_else,
    clippy::collapsible_match,
    clippy::nonminimal_bool,
    clippy::assigning_clones,
    clippy::manual_is_multiple_of
)]
// The behaviour tests are long scenarios that read like the spec's own list.
#![cfg_attr(
    test,
    allow(
        unreachable_pub,
        clippy::field_reassign_with_default,
        clippy::bool_assert_comparison,
        clippy::manual_assert,
        clippy::cast_possible_truncation,
        clippy::items_after_statements,
        clippy::unnecessary_to_owned,
        clippy::assert_is_empty,
        clippy::cloned_ref_to_slice_refs,
        clippy::format_collect,
        clippy::range_plus_one
    )
)]

// The fake broker is for tests: a release build with it enabled (through feature unification or by
// hand) is refused at compile time, and so is the test address table that accepts the
// documentation ranges.
#[cfg(all(
    feature = "fake-broker",
    not(feature = "fake-broker-dev"),
    not(debug_assertions),
    not(test)
))]
compile_error!("the wrendns-tunnel fake-broker feature must never be enabled in a release build");

pub mod backoff;
pub mod client;
pub mod cloud;
pub mod conn;
pub mod entitlement;
pub mod frame;
pub mod hosted;
mod pipe_body;
pub mod proto;
pub mod relay;
pub mod requests;
pub mod roaming;
mod special;
pub mod status;
mod streams;
pub mod tls;

#[cfg(any(test, feature = "fake-broker"))]
pub mod fake_broker;
#[cfg(any(test, feature = "fake-broker"))]
#[allow(clippy::expect_used)] // for tests only
pub mod view_policy;

#[cfg(test)]
mod rollover_vectors;
#[cfg(test)]
mod tests_blob;
#[cfg(test)]
mod tests_close;
#[cfg(test)]
mod tests_cloud;
#[cfg(test)]
mod tests_entitlement;
#[cfg(test)]
mod tests_fix;
#[cfg(test)]
mod tests_identity;
#[cfg(test)]
mod tests_inbound;
#[cfg(test)]
mod tests_relay;
#[cfg(test)]
mod tests_reset;
#[cfg(test)]
mod tests_roaming;
#[cfg(test)]
mod tests_session;
#[cfg(test)]
mod tests_special;
#[cfg(test)]
mod tests_support;
#[cfg(test)]
mod tests_vector_files;
#[cfg(test)]
mod tests_wire;
#[cfg(test)]
mod tls_tests;
#[cfg(test)]
mod vector_files;
#[cfg(test)]
mod vector_judge;
#[cfg(test)]
mod vectors;
