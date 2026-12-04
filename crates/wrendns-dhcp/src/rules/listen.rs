// SPDX-License-Identifier: AGPL-3.0-or-later
//! Listen-only: the first state of every pool and of every start, and the gate a pool passes to
//! serve.
//!
//! REQ: OPS-905, OPS-008. Owner decision 2026-12-03 (Q2): a configuration value `serving = true` is
//! accepted, but the node still starts listen-only at every start and serves only after its own
//! checks pass. The 10-minute minimum is a boot-clock deadline; a start begins it anew.

use crate::status::{HeldBack, PoolState};
use crate::types::{BootMs, DurMs, MIN};

/// The minimum listen-only time before a pool serves (decision 8, default 10 minutes).
pub const MIN_LISTEN_MS: DurMs = 10 * MIN;

/// Where a pool's listen-only stands.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ListenState {
    /// Since when the pool has listened only (a start, or a switch-off).
    pub since: BootMs,
    /// When the minimum listen-only time ends.
    pub minimum_until: BootMs,
}

impl ListenState {
    /// Listen-only from `now` with the minimum counted from `now`: the state of every pool at
    /// every start.
    #[must_use]
    pub const fn begin(now: BootMs, minimum: DurMs) -> Self {
        ListenState {
            since: now,
            minimum_until: now.plus(minimum),
        }
    }

    /// Whether the minimum has passed at `now`.
    pub const fn minimum_passed(&self, now: BootMs) -> bool {
        self.minimum_until.reached(now)
    }
}

/// The state every pool has at a start, whatever the configuration says.
pub const fn state_at_start() -> PoolState {
    PoolState::ListenOnly
}

/// What the gate needs to know about one pool and the node (all plain data). Each field is one
/// independent fact the page names, so the flags stay separate.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GateInput {
    /// The start-up has read the record and the store.
    pub startup_done: bool,
    /// The record and the store could be read.
    pub readable: bool,
    /// Another DHCP server was seen on the network.
    pub other_server_seen: bool,
    /// A known UniFi DHCP range overlaps the pool.
    pub unifi_overlap: bool,
    /// A wait (W or Wl) runs.
    pub waiting: bool,
    /// The store is checked and current (a single node sets it at once).
    pub checked_and_current: bool,
    /// This node is the active and its record names it.
    pub active_and_named: bool,
}

/// The reason a pool that is switched on does not serve yet, in the order the page shows it, or
/// `Ok(())` when every check passed.
pub const fn serve_gate(listen: &ListenState, g: &GateInput, now: BootMs) -> Result<(), HeldBack> {
    if !g.startup_done {
        return Err(HeldBack::ListenOnlyAtStart);
    }
    if !g.readable {
        return Err(HeldBack::Unreadable);
    }
    if !listen.minimum_passed(now) {
        return Err(HeldBack::MinimumListenOnly {
            until: listen.minimum_until,
        });
    }
    if g.other_server_seen {
        return Err(HeldBack::OtherServerSeen);
    }
    if g.unifi_overlap {
        return Err(HeldBack::UnifiOverlap);
    }
    if g.waiting {
        return Err(HeldBack::Waiting);
    }
    if !g.checked_and_current {
        return Err(HeldBack::StoreNotCheckedOrCurrent);
    }
    if !g.active_and_named {
        return Err(HeldBack::NotActive);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok() -> GateInput {
        GateInput {
            startup_done: true,
            readable: true,
            other_server_seen: false,
            unifi_overlap: false,
            waiting: false,
            checked_and_current: true,
            active_and_named: true,
        }
    }

    #[test]
    fn ops_905_listen_only_first_state_every_start() {
        assert_eq!(state_at_start(), PoolState::ListenOnly);
        let l = ListenState::begin(BootMs::new(5_000), MIN_LISTEN_MS);
        assert_eq!(l.since, BootMs::new(5_000));
        // A file that says serving = true changes nothing here: the gate refuses until start-up has
        // read its files, and then until the minimum has passed.
        let mut g = ok();
        g.startup_done = false;
        assert_eq!(
            serve_gate(&l, &g, BootMs::new(9_000_000)),
            Err(HeldBack::ListenOnlyAtStart)
        );
        assert_eq!(
            serve_gate(&l, &ok(), BootMs::new(5_000)),
            Err(HeldBack::MinimumListenOnly {
                until: BootMs::new(5_000 + MIN_LISTEN_MS)
            })
        );
        assert_eq!(
            serve_gate(&l, &ok(), BootMs::new(5_000 + MIN_LISTEN_MS)),
            Ok(())
        );
    }

    #[test]
    fn ops_905_gate_names_each_reason_in_order() {
        let l = ListenState::begin(BootMs::ZERO, MIN_LISTEN_MS);
        let now = BootMs::new(MIN_LISTEN_MS);
        let mut g = ok();
        g.readable = false;
        assert_eq!(serve_gate(&l, &g, now), Err(HeldBack::Unreadable));
        let mut g = ok();
        g.other_server_seen = true;
        g.unifi_overlap = true;
        assert_eq!(serve_gate(&l, &g, now), Err(HeldBack::OtherServerSeen));
        g.other_server_seen = false;
        assert_eq!(serve_gate(&l, &g, now), Err(HeldBack::UnifiOverlap));
        let mut g = ok();
        g.waiting = true;
        assert_eq!(serve_gate(&l, &g, now), Err(HeldBack::Waiting));
        let mut g = ok();
        g.checked_and_current = false;
        assert_eq!(
            serve_gate(&l, &g, now),
            Err(HeldBack::StoreNotCheckedOrCurrent)
        );
        let mut g = ok();
        g.active_and_named = false;
        assert_eq!(serve_gate(&l, &g, now), Err(HeldBack::NotActive));
    }
}
