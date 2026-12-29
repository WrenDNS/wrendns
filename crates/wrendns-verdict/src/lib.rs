// SPDX-License-Identifier: AGPL-3.0-or-later
//! The filtering verdict of one query, in one place (`spec/03` §3 step 6 and the rewrites after it).
//!
//! REQ: FLT-003, FLT-005, FLT-010, FLT-011, FLT-014, FLT-015, FLT-016 — [`decide`] is the order in
//! which quick rules, schedules, list rewrites, lists, group rewrites and safe search decide, and
//! [`inspect`] checks an answer's CNAME targets and addresses. The node's query path uses both, and
//! so can any other program that must decide the same way from the same policy.
//!
//! The crate holds no state of its own (but a per-thread regex cache) and does no I/O. What it does
//! not decide: access, rate limits, special names and local data come before it, and the cache and
//! the upstreams after it.

// REQ: NFR-003 — no unsafe outside wrendns-net.
#![forbid(unsafe_code)]

pub mod answer;
mod filter;
mod order;
mod safe_search;
mod schedule;

use std::net::IpAddr;

pub use filter::{FilterState, MissingList, client_name, workload_table};
pub use order::{
    Action, Answers, Block, Cause, Rules, Verdict, decide, dns64_reverse_target, identify, inspect,
    safe_search_target,
};
pub use safe_search::{SafeSearch, SafeSearchError};
pub use schedule::ScheduleNow;

/// Who sent a query, as far as identification needs (carried into deferred answers).
#[derive(Debug, Clone, Copy)]
pub struct Who {
    /// The sender's address; for a relayed stream only what the relay reported (see `relayed`).
    pub peer: IpAddr,
    /// REQ: CLD-901 (T36.4) — the query came over a relayed stream: `peer` describes and limits
    /// but never identifies, so it is left out of every match (`addr`).
    pub relayed: bool,
    pub mac: Option<[u8; 6]>,
    /// From the DoT SNI or the DoH path.
    pub client_id: Option<wrendns_net::ClientId>,
}

impl Who {
    /// The address to match rules and tables against: `None` for a relayed stream, whose address
    /// is the cloud's claim (REQ: CLD-901, spec/14 §12.2).
    #[inline]
    pub fn addr(&self) -> Option<&IpAddr> {
        (!self.relayed).then_some(&self.peer)
    }
}

/// Unix seconds now (0 before 1970).
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
