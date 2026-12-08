// SPDX-License-Identifier: AGPL-3.0-or-later
//! The commands the node sends to the DHCP thread.
//!
//! REQ: OPS-905, OPS-008. "Check now" (one DISCOVER on an administrator's press) is deliberately
//! NOT a [`Command`]: it travels as a message of the node's own thread type that carries the
//! admin-press token, so no holder of the command sender of the rules can start a DISCOVER
//! (T51.3 acceptance 14).

use std::net::Ipv4Addr;

/// A command to the thread. Every variant is the result of a guarded, audited action or of the
/// node's own shutdown.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Command {
    /// An admin's release of an address (RESET, rule 5): the next renewal gets a NAK and the
    /// address follows the reuse rule.
    Release {
        /// The address.
        addr: Ipv4Addr,
    },
    /// The typed "lease store restored" action (rule 6): the store is reported restored and the
    /// node waits Wl.
    StoreRestored,
    /// The guarded early end of Wl (decision 12; only an admin ends Wl early).
    EndWait,
    /// Switch serving of a pool on or off (the guarded switch-on, ADR-956).
    SetServing {
        /// The pool's name.
        pool: String,
        /// `true` to serve (after the node's own checks pass), `false` to go listen-only.
        on: bool,
    },
    /// Stop the thread.
    Stop,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An exhaustive match: adding a variant (a "check now" above all) fails to compile here until
    /// the owner of this file decides, and the test names every variant that exists.
    fn name(c: &Command) -> &'static str {
        match c {
            Command::Release { .. } => "release",
            Command::StoreRestored => "store_restored",
            Command::EndWait => "end_wait",
            Command::SetServing { .. } => "set_serving",
            Command::Stop => "stop",
        }
    }

    /// A compile-time guard in the main: `name` is an exhaustive match, so a new variant must be
    /// named there. The array below is checked at run time for the variants it lists.
    #[test]
    fn ops_905_command_has_no_check_now() {
        let all = [
            Command::Release {
                addr: Ipv4Addr::new(192, 0, 2, 1),
            },
            Command::StoreRestored,
            Command::EndWait,
            Command::SetServing {
                pool: "lan".into(),
                on: true,
            },
            Command::Stop,
        ];
        for c in &all {
            let n = name(c);
            assert!(!n.contains("check") && !n.contains("discover"), "{n}");
            assert!(!format!("{c:?}").to_lowercase().contains("check"));
        }
    }
}
