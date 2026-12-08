// SPDX-License-Identifier: AGPL-3.0-or-later
//! The plain-data status snapshot of the DHCP thread, one entry per pool.
//!
//! REQ: OPS-905, OPS-008. The thread builds a [`Status`] and the node publishes it (for the DHCP
//! and Cluster pages, `get_dhcp_status` and the metrics); nothing here reads a clock or a store.
//! Times are boot-clock points ([`BootMs`]); the node turns them into wall-clock text for display
//! only (rule 7).

use std::net::Ipv4Addr;

use crate::types::{BootMs, NodeId, Wait, WaitCause, WaitKind};

/// The state of a pool (`docs/design/dhcp.md` section 6: listen-only is the first state of every
/// pool and of every start).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum PoolState {
    /// Listening and recording; answers nothing.
    #[default]
    ListenOnly,
    /// Serving: this node is the active and its checks passed.
    Serving,
    /// Not serving by the configuration or by an admin's switch-off.
    Off,
}

/// Why a pool that is switched on is not serving yet (section 6, rule 6 and the owner's decisions
/// of 2026-12-03).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HeldBack {
    /// The node starts listen-only at every start, also when the file says `serving = true`.
    ListenOnlyAtStart,
    /// The minimum listen-only time (10 minutes) has not passed; it ends at this boot time.
    MinimumListenOnly {
        /// When the minimum ends.
        until: BootMs,
    },
    /// Another DHCP server was seen on the network.
    OtherServerSeen,
    /// A UniFi network's DHCP range that is known overlaps the pool.
    UnifiOverlap,
    /// A wait (W or Wl) is running; see [`PoolStatus::wait`].
    Waiting,
    /// The store is not checked or not current (rule 6).
    StoreNotCheckedOrCurrent,
    /// This node is not the active, or its record does not name it (rules 1 and 2).
    NotActive,
    /// The record or the store could not be read.
    Unreadable,
}

/// A running wait as the pages show it (rule 5: "The DHCP and Cluster pages show each wait, its
/// reason and the time left").
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WaitStatus {
    /// W or Wl.
    pub kind: WaitKind,
    /// The reason.
    pub cause: WaitCause,
    /// The end, on the boot clock.
    pub ends: BootMs,
}

impl WaitStatus {
    /// The status of a stored wait.
    pub const fn of(w: &Wait) -> Self {
        WaitStatus {
            kind: w.kind(),
            cause: w.cause,
            ends: w.until,
        }
    }
}

/// Another DHCP server seen on the network (passive detection, or the answer to "Check now").
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ServerSeen {
    /// The server's address (option 54 or the source address).
    pub addr: Ipv4Addr,
    /// When it was last seen, on the boot clock.
    pub last_seen: BootMs,
}

/// The leased and total addresses of a pool.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct PoolUse {
    /// Addresses in ACTIVE leases (rule 4's sense).
    pub active: u32,
    /// Addresses in the range, exclusions removed.
    pub total: u32,
}

/// One pool's snapshot.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PoolStatus {
    /// The pool's name in the configuration.
    pub pool: String,
    /// The state.
    pub state: PoolState,
    /// The first address of the range.
    pub range_start: Ipv4Addr,
    /// The last address of the range.
    pub range_end: Ipv4Addr,
    /// The use of the range.
    pub usage: PoolUse,
    /// The active node (`None` while no record names one).
    pub active_node: Option<NodeId>,
    /// The running wait, the one that ends last when several run.
    pub wait: Option<WaitStatus>,
    /// Devices that asked and got no answer (since the start or the last wait).
    pub asked_unanswered: u32,
    /// Clients renewed during the wait (the guarded early end lists them).
    pub renewed_in_wait: u32,
    /// Other DHCP servers seen.
    pub servers_seen: Vec<ServerSeen>,
    /// Addresses in conflict (rule 8) or abandoned.
    pub conflicts: u32,
    /// Since when the pool has listened only (`None` while it serves).
    pub listen_only_since: Option<BootMs>,
    /// Why a switched-on pool is not serving; `None` while it serves or is off.
    pub held_back: Option<HeldBack>,
    /// A configured UniFi gateway could not be read (owner decision 2026-12-03, Q1: the switch-on is
    /// allowed with an acknowledgement, and an alert runs until a read succeeds).
    pub unifi_unreadable: bool,
}

/// The snapshot of the whole thread.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Status {
    /// One entry per configured pool, in configuration order.
    pub pools: Vec<PoolStatus>,
}

impl Status {
    /// Whether any pool is serving.
    pub fn any_serving(&self) -> bool {
        self.pools.iter().any(|p| p.state == PoolState::Serving)
    }

    /// The pool of a name.
    pub fn pool(&self, name: &str) -> Option<&PoolStatus> {
        self.pools.iter().find(|p| p.pool == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(name: &str, state: PoolState) -> PoolStatus {
        PoolStatus {
            pool: name.to_string(),
            state,
            range_start: Ipv4Addr::new(192, 0, 2, 100),
            range_end: Ipv4Addr::new(192, 0, 2, 200),
            usage: PoolUse::default(),
            active_node: Some(0),
            wait: None,
            asked_unanswered: 0,
            renewed_in_wait: 0,
            servers_seen: Vec::new(),
            conflicts: 0,
            listen_only_since: None,
            held_back: None,
            unifi_unreadable: false,
        }
    }

    #[test]
    fn ops_905_status_lookup_and_serving() {
        let s = Status {
            pools: vec![
                pool("lan", PoolState::ListenOnly),
                pool("iot", PoolState::Serving),
            ],
        };
        assert!(s.any_serving());
        assert_eq!(s.pool("lan").map(|p| p.state), Some(PoolState::ListenOnly));
        assert!(s.pool("none").is_none());
        assert!(!Status::default().any_serving());
        assert_eq!(PoolState::default(), PoolState::ListenOnly);
    }

    #[test]
    fn ops_905_wait_status_carries_kind_cause_and_end() {
        let w = Wait {
            cause: WaitCause::StoreLost,
            until: BootMs::new(9),
            watch: None,
        };
        let ws = WaitStatus::of(&w);
        assert_eq!(ws.kind, WaitKind::Wl);
        assert_eq!(ws.cause, WaitCause::StoreLost);
        assert_eq!(ws.ends, BootMs::new(9));
    }
}
