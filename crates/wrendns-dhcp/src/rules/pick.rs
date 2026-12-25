// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pure address selection, pool membership, exclusions, reservations, reuse waits and in-memory
//! offers (`docs/design/dhcp.md` section 4.5 rules 4, 5, 7 and 9).
//!
//! REQ: OPS-008, CLU-903. Nothing here touches a clock, socket or store: `now` is an argument.

use core::net::Ipv4Addr;
use std::collections::BTreeMap;

use crate::types::{
    ABANDON_MS, BootMs, ClientKey, D_MS, DurMs, LeaseRow, LeaseState, OFFER_MS, RELAY, RHO,
};

/// Maximum number of simultaneous in-memory offers (design section 12 / T51.3).
pub const MAX_OFFERS: usize = 1_024;

/// A pool's address space, reservations and timers as the pure lease rules read them.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PoolDef {
    /// Pool name.
    pub name: String,
    /// Network address (host bits cleared) and prefix length (8..=30).
    pub network: Ipv4Addr,
    /// CIDR prefix length.
    pub prefix: u8,
    /// First dynamic address handed out.
    pub range_start: Ipv4Addr,
    /// Last dynamic address handed out.
    pub range_end: Ipv4Addr,
    /// Excluded address ranges inside `[range_start, range_end]`.
    pub exclusions: Vec<(Ipv4Addr, Ipv4Addr)>,
    /// Fixed reservations keyed by client identifier / MAC.
    pub reservations: BTreeMap<ClientKey, Ipv4Addr>,
    /// Desired lease time in milliseconds.
    pub lease_ms: DurMs,
    /// Maximum client lead time in milliseconds.
    pub mclt_ms: DurMs,
    /// Optional explicit T1 renewal timer in milliseconds (default: half granted lease).
    pub t1_ms: Option<DurMs>,
    /// Optional explicit T2 rebind timer in milliseconds (default: 7/8 granted lease).
    pub t2_ms: Option<DurMs>,
    /// REQ: OPS-008 (T51.8) — allowed DHCP relay agents `(network_addr, prefix)` for `giaddr`
    /// matching. Empty: direct local LAN pool only.
    pub relay_agents: Vec<(Ipv4Addr, u8)>,
}

impl PoolDef {
    /// Whether this pool serves relayed clients (`giaddr`) rather than a direct local LAN.
    #[must_use]
    pub fn is_relayed(&self) -> bool {
        !self.relay_agents.is_empty()
    }

    /// REQ: OPS-008 (T51.8) — whether `giaddr` matches one of this pool's configured relay agents.
    #[must_use]
    pub fn matches_relay(&self, giaddr: Ipv4Addr) -> bool {
        if giaddr.is_unspecified() || self.relay_agents.is_empty() {
            return false;
        }
        let v = u32::from(giaddr);
        self.relay_agents.iter().any(|&(net, prefix)| {
            if !(1..=32).contains(&prefix) {
                return false;
            }
            let mask = u32::MAX << (32 - u32::from(prefix));
            (v & mask) == (u32::from(net) & mask)
        })
    }
    /// Whether `addr` falls inside this pool's subnet (excluding network and broadcast addresses).
    pub fn in_network(&self, addr: Ipv4Addr) -> bool {
        if !(8..=30).contains(&self.prefix) {
            return false;
        }
        let mask = u32::MAX << (32 - u32::from(self.prefix));
        let net = u32::from(self.network) & mask;
        let bcast = net | !mask;
        let v = u32::from(addr);
        (v & mask) == net && v != net && v != bcast
    }

    /// Whether `addr` is inside `[range_start, range_end]` and not excluded.
    pub fn in_dynamic_range(&self, addr: Ipv4Addr) -> bool {
        let v = u32::from(addr);
        if v < u32::from(self.range_start) || v > u32::from(self.range_end) {
            return false;
        }
        !self
            .exclusions
            .iter()
            .any(|(lo, hi)| v >= u32::from(*lo) && v <= u32::from(*hi))
    }

    /// The client that holds a reservation for `addr`, if any.
    pub fn reserved_for(&self, addr: Ipv4Addr) -> Option<&ClientKey> {
        self.reservations
            .iter()
            .find_map(|(k, a)| (*a == addr).then_some(k))
    }

    /// The reserved address for `client`, if any (must sit inside the pool's network).
    pub fn reservation_of(&self, client: &ClientKey) -> Option<Ipv4Addr> {
        self.reservations
            .get(client)
            .copied()
            .filter(|a| self.in_network(*a))
    }

    /// Whether `addr` may be granted or renewed for `client` under rule 9: either reserved for
    /// `client` (inside the network), or in the dynamic range and not reserved for another client.
    pub fn valid_for(&self, addr: Ipv4Addr, client: &ClientKey) -> bool {
        if let Some(holder) = self.reserved_for(addr) {
            return holder == client && self.in_network(addr);
        }
        self.in_dynamic_range(addr)
    }

    /// Computes `(lease_secs, t1_secs, t2_secs)` for a granted duration `dur_ms`.
    pub fn reply_timers(&self, dur_ms: DurMs) -> (u32, u32, u32) {
        let lease_s = u32::try_from((dur_ms / 1000).max(1)).unwrap_or(u32::MAX);
        let full_lease = dur_ms >= self.lease_ms;
        let default_t1 = (lease_s / 2).max(1);
        // Eighths first, as replies have always carried it (no change for a pool without T2).
        let default_t2 = (lease_s / 8 * 7).max(default_t1);
        if !full_lease {
            return (lease_s, default_t1, default_t2);
        }
        let secs = |ms: Option<DurMs>| ms.and_then(|ms| u32::try_from((ms / 1000).max(1)).ok());
        let t1 = secs(self.t1_ms).unwrap_or(default_t1);
        let t2 = secs(self.t2_ms).unwrap_or(default_t2);
        // A client needs T1 < T2 < lease. The configuration check refuses anything else; a pair that
        // gets here all the same is replaced as a whole.
        if t1 >= t2 || t2 >= lease_s {
            return (lease_s, default_t1, default_t2);
        }
        (lease_s, t1, t2)
    }
}

/// Rule 5 & Rule 7: reuse wait deadline from a row's upper bound `t` (`max(E, P)`), with rate
/// margin `rho`, relay factor `1.004^h`, and delay margin `D`.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]
pub fn reuse_deadline(t: BootMs, now: BootMs, h: u32) -> BootMs {
    let rem = t.since(now).max(0) as f64;
    let relay = RELAY.powi(i32::try_from(h).unwrap_or(i32::MAX));
    let len = ((rem * (1.0 + RHO) * relay) as DurMs).saturating_add(D_MS);
    now.plus(len)
}

/// Rule 5: ABANDONED waits the longer of 10 minutes (`ABANDON_MS`) and the address's existing
/// reuse wait.
pub fn abandon_deadline(existing_reuse: Option<BootMs>, now: BootMs) -> BootMs {
    let floor = now.plus(ABANDON_MS);
    existing_reuse.map_or(floor, |u| u.max(floor))
}

/// One in-memory offer (rule 4: memory only, 60 s).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Offer {
    /// Offered address.
    pub addr: Ipv4Addr,
    /// Client that received the offer.
    pub client: ClientKey,
    /// Expiry on the boot clock (`now + OFFER_MS`).
    pub until: BootMs,
}

/// In-memory offer table: 60 s lifetime, cap [`MAX_OFFERS`] (1,024), at most one offer per client.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct OfferBook {
    by_addr: BTreeMap<Ipv4Addr, Offer>,
}

impl OfferBook {
    /// Drops offers that have expired at `now`.
    pub fn prune(&mut self, now: BootMs) {
        self.by_addr.retain(|_, o| o.until > now);
    }

    /// Number of live offers (after pruning or as currently stored).
    pub fn len(&self) -> usize {
        self.by_addr.len()
    }

    /// Whether the offer book is empty.
    pub fn is_empty(&self) -> bool {
        self.by_addr.is_empty()
    }

    /// The live offer held for `addr` at `now`, if any.
    pub fn get(&self, addr: Ipv4Addr, now: BootMs) -> Option<&Offer> {
        self.by_addr.get(&addr).filter(|o| o.until > now)
    }

    /// The live offer held by `client` at `now`, if any.
    pub fn for_client(&self, client: &ClientKey, now: BootMs) -> Option<&Offer> {
        self.by_addr
            .values()
            .find(|o| &o.client == client && o.until > now)
    }

    /// Records an offer of `addr` to `client` for `OFFER_MS` from `now`. Replaces any earlier
    /// offer for `client`. Returns `false` if the book is already at [`MAX_OFFERS`] for other
    /// clients.
    pub fn record(&mut self, addr: Ipv4Addr, client: ClientKey, now: BootMs) -> bool {
        self.prune(now);
        // One offer per client: drop any previous offer for this client.
        self.by_addr.retain(|_, o| o.client != client);
        if !self.by_addr.contains_key(&addr) && self.by_addr.len() >= MAX_OFFERS {
            return false;
        }
        self.by_addr.insert(
            addr,
            Offer {
                addr,
                client,
                until: now.plus(OFFER_MS),
            },
        );
        true
    }

    /// Consumes the offer for `addr` (e.g. when committed as ACTIVE or declined).
    pub fn remove(&mut self, addr: Ipv4Addr) -> Option<Offer> {
        self.by_addr.remove(&addr)
    }

    /// Whether `addr` is actively offered to a different client at `now`.
    pub fn offered_to_other(&self, addr: Ipv4Addr, client: &ClientKey, now: BootMs) -> bool {
        self.get(addr, now).is_some_and(|o| &o.client != client)
    }
}

/// Whether `addr` can be offered or granted to `client` at `now` under rules 4, 5 and 9.
pub fn address_available(
    pool: &PoolDef,
    addr: Ipv4Addr,
    client: &ClientKey,
    rows: &BTreeMap<Ipv4Addr, LeaseRow>,
    reuse: &BTreeMap<Ipv4Addr, BootMs>,
    offers: &OfferBook,
    now: BootMs,
) -> bool {
    if !pool.valid_for(addr, client) {
        return false;
    }
    if offers.offered_to_other(addr, client, now) {
        return false;
    }
    let reuse_passed = reuse.get(&addr).is_none_or(|u| u.reached(now));
    match rows.get(&addr) {
        None => reuse_passed,
        Some(row) => {
            if row.in_conflict() {
                return false;
            }
            if row.state == LeaseState::Abandoned {
                return reuse_passed;
            }
            if row.is_active(now) {
                return row.client.as_ref() == Some(client);
            }
            // Same client gets its own address back without the reuse wait (rule 5), except when
            // ABANDONED or in conflict (handled above). Another client must wait past reuse.
            if row.client.as_ref() == Some(client) {
                true
            } else {
                reuse_passed
            }
        }
    }
}

/// Picks an address for `client` in exact order:
/// 1. Reservation for `client` (if available under rules 4 & 5)
/// 2. Own existing lease (or live offer)
/// 3. Asked address (`requested`, option 50)
/// 4. First free address in `pool.range_start..=pool.range_end` past its reuse wait.
pub fn pick_address(
    pool: &PoolDef,
    client: &ClientKey,
    requested: Option<Ipv4Addr>,
    rows: &BTreeMap<Ipv4Addr, LeaseRow>,
    reuse: &BTreeMap<Ipv4Addr, BootMs>,
    offers: &OfferBook,
    now: BootMs,
) -> Option<Ipv4Addr> {
    // 1. Reservation for this client: if reserved, only that address is considered.
    if let Some(res_ip) = pool.reservation_of(client) {
        return address_available(pool, res_ip, client, rows, reuse, offers, now).then_some(res_ip);
    }

    // 2. Own existing lease (prefer active, then any non-abandoned row for this client).
    if let Some(addr) = rows
        .values()
        .find(|r| {
            r.client.as_ref() == Some(client)
                && r.is_active(now)
                && address_available(pool, r.addr, client, rows, reuse, offers, now)
        })
        .map(|r| r.addr)
    {
        return Some(addr);
    }
    if let Some(addr) = rows
        .values()
        .find(|r| {
            r.client.as_ref() == Some(client)
                && r.state != LeaseState::Abandoned
                && address_available(pool, r.addr, client, rows, reuse, offers, now)
        })
        .map(|r| r.addr)
    {
        return Some(addr);
    }
    if let Some(offer) = offers.for_client(client, now)
        && address_available(pool, offer.addr, client, rows, reuse, offers, now)
    {
        return Some(offer.addr);
    }

    // 3. Asked address (option 50).
    if let Some(req) = requested
        && address_available(pool, req, client, rows, reuse, offers, now)
    {
        return Some(req);
    }

    // 4. First free address in range past reuse wait.
    let start = u32::from(pool.range_start);
    let end = u32::from(pool.range_end);
    for raw in start..=end {
        let candidate = Ipv4Addr::from(raw);
        if address_available(pool, candidate, client, rows, reuse, offers, now) {
            return Some(candidate);
        }
    }
    None
}
