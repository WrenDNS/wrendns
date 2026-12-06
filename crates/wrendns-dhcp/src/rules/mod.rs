// SPDX-License-Identifier: AGPL-3.0-or-later
//! The rule transitions of `docs/design/dhcp.md` section 4.5 (rules 1 to 9) as pure functions.
//!
//! REQ: OPS-008, OPS-905, CLU-903. This stage holds the node-level rules of a single node: the
//! start-up ([`start`]), generations and the chain ([`gen`]), the boot clock ([`clock`]), the waits
//! and the settle deadline ([`wait`]), listen-only and the serving gate ([`listen`]), and the
//! running node's events ([`node`]). Every function takes the state and its inputs, including the
//! time (`now` is an argument), the random generation id and what the files held, and gives back the
//! new state and the effects as data ([`node::Effect`]). Nothing here reads a clock, draws a number,
//! touches a file or a socket; `tests/rules_pure.rs` keeps it so. The lease decisions (rules 3, 4, 8
//! and 9) and the guard belong to the next stage's files and are not here.

pub mod checked;
pub mod clock;
pub mod contact;
pub mod r#gen;
pub mod guard;
pub mod impact;
pub mod lease;
pub mod listen;
pub mod node;
pub mod pick;
pub mod pull;
pub mod record;
pub mod sim_mut;
pub mod start;
pub mod wait;
