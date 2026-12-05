// SPDX-License-Identifier: AGPL-3.0-or-later
//! A deterministic simulator of the failover rules of `docs/design/dhcp.md` section 4.5.
//!
//! It is a MODEL, not product code: no sockets, no real time, no DHCP packet parsing. The state of
//! one node and the transitions of rules 1 to 9 are in [`model`]; the world (nodes, clocks, the
//! election abstraction, the network, clients and the fault events) is in [`world`]; the checker
//! (property P, P1 to P6, I1 to I5) is in [`check`]; fixed schedules are built with [`script`].
//!
//! A violation prints the seed (random runs) and a readable trace: time, node, event, and the rule
//! that allowed the grant. `AMBIGUITIES.md` lists where the note is ambiguous or silent and which
//! reading the model took.

// A model crate: pedantic style lints that only add noise to arithmetic-heavy model code.
#![allow(
    clippy::collapsible_if,
    clippy::collapsible_else_if,
    clippy::needless_return,
    clippy::if_same_then_else,
    clippy::redundant_pattern_matching,
    clippy::pedantic,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::similar_names,
    clippy::needless_pass_by_value
)]

pub(crate) mod bridge;
pub mod check;
pub mod model;
pub mod rng;
pub mod script;
pub mod world;

pub use model::{Mutation, Mutations, Params};
pub use world::{Ev, World, WorldCfg};
