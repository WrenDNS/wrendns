// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pure single-node lease decisions (`docs/design/dhcp.md` section 4.5 rules 4, 5, 8 and 9).
//!
//! REQ: OPS-008, CLU-903, OPS-905. Every transition takes the node state, the lease book, the pool
//! definition, the client event and `now: BootMs`, and returns the reply decision plus pure
//! persistence effects. Nothing here touches a clock, socket or SQLite connection.

use core::net::Ipv4Addr;
use std::collections::BTreeMap;

use crate::dhcp_mutated;
use crate::rules::contact::ext_end;
use crate::rules::node::{Effect, NodeState, start_wait};
use crate::rules::pick::{
    OfferBook, PoolDef, abandon_deadline, address_available, pick_address, reuse_deadline,
};
use crate::rules::sim_mut::SimMut;
use crate::types::{
    ABANDON_MS, BootMs, ClientKey, DurMs, LeaseRow, LeaseState, Stamp, WaitCause, WriteOrder,
};

/// RFC 2131 client state behind a `DHCPREQUEST`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RequestKind {
    /// Broadcast with option 54 (server identifier) and option 50 (requested IP), `ciaddr = 0`.
    Selecting,
    /// Broadcast with option 50 (requested IP), no option 54, `ciaddr = 0`.
    InitReboot,
    /// Unicast to server with `ciaddr` set, no option 50, no option 54.
    Renewing,
    /// Broadcast with `ciaddr` set, no option 50, no option 54.
    Rebinding,
}

/// A parsed client DHCP message normalized for the pure rules.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ClientRequest {
    /// `DHCPDISCOVER`.
    Discover {
        /// Client key (option 61 or MAC).
        client: ClientKey,
        /// Option 50 requested address, if any.
        requested: Option<Ipv4Addr>,
        /// Option 12 host name, if any.
        hostname: Option<String>,
    },
    /// `DHCPREQUEST`.
    Request {
        /// Client key.
        client: ClientKey,
        /// RFC 2131 state.
        kind: RequestKind,
        /// Client's current address (`ciaddr`, if non-zero).
        ciaddr: Option<Ipv4Addr>,
        /// Option 50 requested address, if any.
        requested: Option<Ipv4Addr>,
        /// Option 54 server identifier, if any.
        server_id: Option<Ipv4Addr>,
        /// Option 12 host name, if any.
        hostname: Option<String>,
    },
    /// `DHCPRELEASE`.
    Release {
        /// Client key.
        client: ClientKey,
        /// Address being released (`ciaddr`).
        ciaddr: Ipv4Addr,
    },
    /// `DHCPDECLINE`.
    Decline {
        /// Client key.
        client: ClientKey,
        /// Declined address (option 50 or `ciaddr`).
        addr: Ipv4Addr,
    },
    /// `DHCPINFORM`.
    Inform {
        /// Client key.
        client: ClientKey,
        /// Client's address (`ciaddr`).
        ciaddr: Ipv4Addr,
    },
}

/// Reply the pure lease rules decide for a client packet.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum LeaseDecision {
    /// Send `DHCPOFFER` for `addr`.
    Offer {
        /// Offered IPv4 address.
        addr: Ipv4Addr,
        /// Advertised lease duration in seconds.
        lease_secs: u32,
        /// Option 58 T1 in seconds.
        t1_secs: u32,
        /// Option 59 T2 in seconds.
        t2_secs: u32,
    },
    /// Send `DHCPACK` for `addr` (only AFTER all returned [`LeaseEffect`]s are committed).
    Ack {
        /// Granted IPv4 address.
        addr: Ipv4Addr,
        /// Granted lease duration in seconds.
        lease_secs: u32,
        /// Option 58 T1 in seconds.
        t1_secs: u32,
        /// Option 59 T2 in seconds.
        t2_secs: u32,
        /// True when granted as a rule-4 renewal during `Wl` (counts for `dhcp_renewed_in_wait`).
        renewed_in_wait: bool,
    },
    /// Send `DHCPNAK`.
    Nak {
        /// Reason for logging/metrics.
        reason: &'static str,
    },
    /// Send `DHCPACK` to `DHCPINFORM` (options only, no lease duration).
    InformAck,
    /// Send no reply.
    Silent {
        /// Reason for logging/metrics.
        reason: &'static str,
    },
}

/// Persistence and alert effects emitted by a lease transition. The caller commits every
/// persistence effect before sending the reply in [`LeaseDecision`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum LeaseEffect {
    /// Persist this lease row (and update the record's head for `row.stamp.g`).
    CommitRow(LeaseRow),
    /// Persist the reuse deadline for `addr`.
    SetReuse {
        /// Address.
        addr: Ipv4Addr,
        /// Deadline on the boot clock.
        until: BootMs,
    },
    /// Store or clear the client's host name (subject to privacy level in the store).
    SetHostname {
        /// Address.
        addr: Ipv4Addr,
        /// Host name (`None` clears).
        name: Option<String>,
    },
    /// Single-node old-store detector fired: first grants and reuse are paused.
    DetectorTriggered {
        /// Address the client asked to renew.
        addr: Ipv4Addr,
        /// Requesting client.
        client: ClientKey,
        /// Existing holder in our store, if another client held it.
        existing_holder: Option<ClientKey>,
    },
    /// An address was marked `ABANDONED` due to a conflict or `DECLINE`.
    ConflictAbandoned {
        /// Conflicting address.
        addr: Ipv4Addr,
        /// Source label (`"decline"`, `"neighbour"`, `"dns-client"`).
        source: &'static str,
    },
}

/// In-memory view of the lease store plus in-memory offers and single-node detector state.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct LeaseBook {
    /// Stored rows keyed by IPv4 address.
    pub rows: BTreeMap<Ipv4Addr, LeaseRow>,
    /// Stored reuse deadlines keyed by IPv4 address.
    pub reuse: BTreeMap<Ipv4Addr, BootMs>,
    /// In-memory offers (60 s, cap 1,024).
    pub offers: OfferBook,
    /// Single-node old-store detector: when true, first grants and reuse are paused.
    pub detector_paused: bool,
    /// Epoch of this single node's serving record (default 1).
    pub epoch: u64,
}

impl LeaseBook {
    /// Creates a book loaded from persisted rows and reuse deadlines.
    pub fn from_loaded(rows: Vec<LeaseRow>, reuse: BTreeMap<Ipv4Addr, BootMs>, epoch: u64) -> Self {
        let mut map = BTreeMap::new();
        for r in rows {
            map.insert(r.addr, r);
        }
        LeaseBook {
            rows: map,
            reuse,
            offers: OfferBook::default(),
            detector_paused: false,
            epoch: epoch.max(1),
        }
    }

    fn next_stamp(&self, node: &mut NodeState) -> (Stamp, WriteOrder) {
        node.gens.cur_n = node.gens.cur_n.saturating_add(1);
        let n = node.gens.cur_n;
        let stamp = Stamp {
            g: node.gens.cur,
            n,
        };
        let ord = WriteOrder {
            epoch: self.epoch.max(1),
            owner: node.node,
            seq: node.gens.starts,
            n,
        };
        (stamp, ord)
    }

    fn record_reuse(&mut self, addr: Ipv4Addr, bound: BootMs, now: BootMs, h: u32) -> BootMs {
        let candidate = reuse_deadline(bound, now, h);
        let until = self
            .reuse
            .get(&addr)
            .copied()
            .map_or(candidate, |cur| cur.max(candidate));
        self.reuse.insert(addr, until);
        until
    }
}

/// Starts `Wl` when taking over a pool where another server's leases were seen (decision 15).
pub fn begin_takeover(node: &mut NodeState, now: BootMs) -> Vec<Effect> {
    let mut fx = Vec::new();
    start_wait(node, WaitCause::NewRecord, now, now, &mut fx);
    fx
}

/// Marks a pool address `ABANDONED` when a passive conflict source (neighbour table or DNS client
/// at levels 0/1) observes an address in use by a MAC/host that holds no active lease for it
/// (`docs/design/dhcp.md` section 6, rule 5).
pub fn observe_conflict(
    node: &mut NodeState,
    book: &mut LeaseBook,
    pool: &PoolDef,
    addr: Ipv4Addr,
    seen_mac: Option<[u8; 6]>,
    source: &'static str,
    now: BootMs,
) -> Vec<LeaseEffect> {
    if !pool.in_dynamic_range(addr) && pool.reserved_for(addr).is_none() {
        return Vec::new();
    }
    if let Some(existing) = book.rows.get(&addr) {
        if existing.is_active(now) {
            // If we know the observed MAC and it matches the active lease holder (either plain MAC
            // or Ethernet client-id 0x01 + MAC), there is no conflict.
            if let Some(mac) = seen_mac
                && matches_mac(existing.client.as_ref(), mac)
            {
                return Vec::new();
            }
            if seen_mac.is_none() {
                // DNS client observation carries only IP: an active lease explains traffic.
                return Vec::new();
            }
        }
        if existing.state == LeaseState::Abandoned
            && book.reuse.get(&addr).is_some_and(|u| !u.reached(now))
        {
            return Vec::new();
        }
    }
    let mut fx = Vec::new();
    mark_abandoned(node, book, pool, addr, source, now, &mut fx);
    fx
}

fn matches_mac(client: Option<&ClientKey>, mac: [u8; 6]) -> bool {
    match client {
        Some(ClientKey::Mac(m)) => *m == mac,
        Some(ClientKey::Id(bytes)) => {
            bytes.len() == 7 && bytes.first() == Some(&1) && bytes.get(1..7) == Some(mac.as_slice())
        }
        None => false,
    }
}

fn mark_abandoned(
    node: &mut NodeState,
    book: &mut LeaseBook,
    pool: &PoolDef,
    addr: Ipv4Addr,
    source: &'static str,
    now: BootMs,
    fx: &mut Vec<LeaseEffect>,
) {
    let existing_reuse = book.reuse.get(&addr).copied();
    let until = abandon_deadline(existing_reuse, now);
    let (stamp, ord) = book.next_stamp(node);
    let row = LeaseRow {
        addr,
        client: None,
        state: LeaseState::Abandoned,
        e: now,
        p: now,
        mclt: pool.mclt_ms,
        lease: pool.lease_ms,
        conflict: None,
        h: 0,
        stamp,
        ord,
    };
    book.offers.remove(addr);
    book.rows.insert(addr, row.clone());
    book.reuse.insert(addr, until);
    fx.push(LeaseEffect::CommitRow(row));
    fx.push(LeaseEffect::SetReuse { addr, until });
    fx.push(LeaseEffect::SetHostname { addr, name: None });
    fx.push(LeaseEffect::ConflictAbandoned { addr, source });
}

/// Admin **Release** (`RESET`, rule 5): marks the lease `RESET` so the client's next renewal gets
/// a `DHCPNAK`, while preserving the reuse deadline.
pub fn admin_reset(
    node: &mut NodeState,
    book: &mut LeaseBook,
    addr: Ipv4Addr,
    now: BootMs,
) -> Vec<LeaseEffect> {
    let Some(existing) = book.rows.get(&addr).cloned() else {
        return Vec::new();
    };
    let (stamp, ord) = book.next_stamp(node);
    let row = LeaseRow {
        state: LeaseState::Reset,
        e: now,
        stamp,
        ord,
        ..existing
    };
    let bound = row.e.max(row.p);
    let until = book.record_reuse(addr, bound, now, row.h);
    book.rows.insert(addr, row.clone());
    vec![
        LeaseEffect::CommitRow(row),
        LeaseEffect::SetReuse { addr, until },
    ]
}

fn can_grant_new(node: &NodeState, book: &LeaseBook, now: BootMs) -> bool {
    node.checked && !node.book.any_running(now) && !book.detector_paused
}

#[allow(clippy::too_many_arguments)]
fn commit_grant(
    node: &mut NodeState,
    book: &mut LeaseBook,
    pool: &PoolDef,
    addr: Ipv4Addr,
    client: ClientKey,
    dur_ms: DurMs,
    hostname: Option<String>,
    now: BootMs,
    fx: &mut Vec<LeaseEffect>,
) -> (u32, u32, u32) {
    let (lease_secs, t1_secs, t2_secs) = pool.reply_timers(dur_ms);
    let granted_ms = i64::from(lease_secs).saturating_mul(1000);
    let e = now.plus(granted_ms);
    // Rule 4: P = now + T1 + desired lease.
    let p = now
        .plus(i64::from(t1_secs).saturating_mul(1000))
        .plus(pool.lease_ms);
    let (stamp, ord) = book.next_stamp(node);
    let row = LeaseRow {
        addr,
        client: Some(client),
        state: LeaseState::Active,
        e,
        p,
        mclt: pool.mclt_ms,
        lease: pool.lease_ms,
        conflict: None,
        h: 0,
        stamp,
        ord,
    };
    let until = book.record_reuse(addr, e.max(p), now, 0);
    book.offers.remove(addr);
    book.rows.insert(addr, row.clone());
    fx.push(LeaseEffect::CommitRow(row));
    fx.push(LeaseEffect::SetReuse { addr, until });
    if let Some(name) = hostname {
        fx.push(LeaseEffect::SetHostname {
            addr,
            name: Some(name),
        });
    }
    (lease_secs, t1_secs, t2_secs)
}

/// Processes one client DHCP packet against the single-node rules and returns the reply decision
/// and persistence effects.
#[must_use]
pub fn handle_request(
    node: &mut NodeState,
    book: &mut LeaseBook,
    pool: &PoolDef,
    server_ip: Ipv4Addr,
    req: ClientRequest,
    now: BootMs,
) -> (LeaseDecision, Vec<LeaseEffect>) {
    book.offers.prune(now);
    let mut fx = Vec::new();
    match req {
        ClientRequest::Discover {
            client, requested, ..
        } => {
            if !can_grant_new(node, book, now) {
                return (
                    LeaseDecision::Silent {
                        reason: "wait-or-detector-active",
                    },
                    fx,
                );
            }
            let Some(addr) = pick_address(
                pool,
                &client,
                requested,
                &book.rows,
                &book.reuse,
                &book.offers,
                now,
            ) else {
                return (
                    LeaseDecision::Silent {
                        reason: "pool-full",
                    },
                    fx,
                );
            };
            if !book.offers.record(addr, client, now) {
                return (
                    LeaseDecision::Silent {
                        reason: "offer-cap-reached",
                    },
                    fx,
                );
            }
            let first_dur = pool.mclt_ms.min(pool.lease_ms);
            let (lease_secs, t1_secs, t2_secs) = pool.reply_timers(first_dur);
            (
                LeaseDecision::Offer {
                    addr,
                    lease_secs,
                    t1_secs,
                    t2_secs,
                },
                fx,
            )
        }
        ClientRequest::Request {
            client,
            kind,
            ciaddr,
            requested,
            server_id,
            hostname,
        } => handle_dhcp_request(
            node, book, pool, server_ip, client, kind, ciaddr, requested, server_id, hostname, now,
            &mut fx,
        ),
        ClientRequest::Release { client, ciaddr } => {
            // Rule 9: RELEASE counts only from the holder; forged releases are ignored.
            if let Some(existing) = book.rows.get(&ciaddr).cloned()
                && existing.client.as_ref() == Some(&client)
                && existing.is_active(now)
            {
                let (stamp, ord) = book.next_stamp(node);
                let row = LeaseRow {
                    state: LeaseState::Released,
                    e: now,
                    stamp,
                    ord,
                    ..existing
                };
                // Rule 5: no early free on release; reuse deadline stays at least what E/P needed.
                let until = book.record_reuse(ciaddr, existing.e.max(existing.p), now, existing.h);
                book.rows.insert(ciaddr, row.clone());
                fx.push(LeaseEffect::CommitRow(row));
                fx.push(LeaseEffect::SetReuse {
                    addr: ciaddr,
                    until,
                });
            }
            (LeaseDecision::Silent { reason: "release" }, fx)
        }
        ClientRequest::Decline { client, addr } => {
            // Rule 9: DECLINE counts only from the client that holds the lease or offer.
            let holds_lease = book
                .rows
                .get(&addr)
                .is_some_and(|r| r.client.as_ref() == Some(&client) && r.is_active(now));
            let holds_offer = book
                .offers
                .get(addr, now)
                .is_some_and(|o| o.client == client);
            if holds_lease || holds_offer {
                mark_abandoned(node, book, pool, addr, "decline", now, &mut fx);
            }
            (LeaseDecision::Silent { reason: "decline" }, fx)
        }
        ClientRequest::Inform { .. } => (LeaseDecision::InformAck, fx),
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn handle_dhcp_request(
    node: &mut NodeState,
    book: &mut LeaseBook,
    pool: &PoolDef,
    server_ip: Ipv4Addr,
    client: ClientKey,
    kind: RequestKind,
    ciaddr: Option<Ipv4Addr>,
    requested: Option<Ipv4Addr>,
    chosen_server: Option<Ipv4Addr>,
    hostname: Option<String>,
    now: BootMs,
    fx: &mut Vec<LeaseEffect>,
) -> (LeaseDecision, Vec<LeaseEffect>) {
    let in_wait = node.book.any_running(now) || !node.checked;

    match kind {
        RequestKind::Selecting => {
            if chosen_server != Some(server_ip) {
                return (
                    LeaseDecision::Silent {
                        reason: "other-server-selected",
                    },
                    Vec::new(),
                );
            }
            // Rule 4: SELECTING never receives a lease during Wl or when detector paused grants.
            if !can_grant_new(node, book, now) {
                return (
                    LeaseDecision::Silent {
                        reason: "wait-or-detector-active",
                    },
                    Vec::new(),
                );
            }
            let Some(addr) = requested else {
                return (
                    LeaseDecision::Nak {
                        reason: "missing-requested-ip",
                    },
                    Vec::new(),
                );
            };
            // Conflict row: NAK either client (rule 4 / rule 8).
            if let Some(row) = book.rows.get(&addr)
                && row.in_conflict()
            {
                return (
                    LeaseDecision::Nak {
                        reason: "address-in-conflict",
                    },
                    Vec::new(),
                );
            }
            if !address_available(
                pool,
                addr,
                &client,
                &book.rows,
                &book.reuse,
                &book.offers,
                now,
            ) {
                return (
                    LeaseDecision::Nak {
                        reason: "address-unavailable",
                    },
                    Vec::new(),
                );
            }
            // Rule 4: first grant ends at most min(MCLT, L).
            let dur = pool.mclt_ms.min(pool.lease_ms);
            let (lease_secs, t1_secs, t2_secs) =
                commit_grant(node, book, pool, addr, client, dur, hostname, now, fx);
            (
                LeaseDecision::Ack {
                    addr,
                    lease_secs,
                    t1_secs,
                    t2_secs,
                    renewed_in_wait: false,
                },
                core::mem::take(fx),
            )
        }
        RequestKind::InitReboot => {
            // Rule 4: renewals during Wl do NOT hold for INIT-REBOOT.
            if !can_grant_new(node, book, now) {
                return (
                    LeaseDecision::Silent {
                        reason: "wait-or-detector-active",
                    },
                    Vec::new(),
                );
            }
            let Some(addr) = requested else {
                return (
                    LeaseDecision::Silent {
                        reason: "missing-requested-ip",
                    },
                    Vec::new(),
                );
            };
            if !pool.in_network(addr) {
                return (
                    LeaseDecision::Nak {
                        reason: "wrong-network",
                    },
                    Vec::new(),
                );
            }
            match book.rows.get(&addr).cloned() {
                None => {
                    // RFC 2131 §4.3.2 & design section 8: silence for unknown clients in INIT-REBOOT.
                    (
                        LeaseDecision::Silent {
                            reason: "unknown-init-reboot",
                        },
                        Vec::new(),
                    )
                }
                Some(row) if row.in_conflict() => (
                    LeaseDecision::Nak {
                        reason: "address-in-conflict",
                    },
                    Vec::new(),
                ),
                Some(_row) if !pool.valid_for(addr, &client) => (
                    LeaseDecision::Nak {
                        reason: "out-of-range-or-reserved",
                    },
                    Vec::new(),
                ),
                Some(row)
                    if row.state == LeaseState::Reset && row.client.as_ref() == Some(&client) =>
                {
                    (
                        LeaseDecision::Nak {
                            reason: "admin-reset",
                        },
                        Vec::new(),
                    )
                }
                Some(row) if row.state == LeaseState::Abandoned => (
                    LeaseDecision::Nak {
                        reason: "abandoned",
                    },
                    Vec::new(),
                ),
                Some(row) if row.client.as_ref() == Some(&client) && row.is_active(now) => {
                    // Checked & current single node extends active lease up to L.
                    let (lease_secs, t1_secs, t2_secs) = commit_grant(
                        node,
                        book,
                        pool,
                        addr,
                        client,
                        pool.lease_ms,
                        hostname,
                        now,
                        fx,
                    );
                    (
                        LeaseDecision::Ack {
                            addr,
                            lease_secs,
                            t1_secs,
                            t2_secs,
                            renewed_in_wait: false,
                        },
                        core::mem::take(fx),
                    )
                }
                Some(row) if row.is_active(now) => {
                    // Held by another client -> NAK.
                    (
                        LeaseDecision::Nak {
                            reason: "held-by-other-client",
                        },
                        Vec::new(),
                    )
                }
                Some(row) if row.client.as_ref() == Some(&client) => {
                    // Expired/released own address -> first grant up to min(MCLT, L).
                    let dur = pool.mclt_ms.min(pool.lease_ms);
                    let (lease_secs, t1_secs, t2_secs) =
                        commit_grant(node, book, pool, addr, client, dur, hostname, now, fx);
                    (
                        LeaseDecision::Ack {
                            addr,
                            lease_secs,
                            t1_secs,
                            t2_secs,
                            renewed_in_wait: false,
                        },
                        core::mem::take(fx),
                    )
                }
                Some(_) => (
                    LeaseDecision::Silent {
                        reason: "unknown-init-reboot",
                    },
                    Vec::new(),
                ),
            }
        }
        RequestKind::Renewing | RequestKind::Rebinding => {
            // Rule 4: RENEWING/REBINDING must carry ciaddr and no option 50.
            let Some(addr) = ciaddr else {
                return (
                    LeaseDecision::Silent {
                        reason: "missing-ciaddr",
                    },
                    Vec::new(),
                );
            };
            if requested.is_some() {
                return (
                    LeaseDecision::Silent {
                        reason: "unexpected-option-50",
                    },
                    Vec::new(),
                );
            }
            if !pool.in_network(addr) {
                return (
                    LeaseDecision::Nak {
                        reason: "wrong-network",
                    },
                    Vec::new(),
                );
            }

            let existing = book.rows.get(&addr).cloned();

            // Rule 4 / Rule 8: an address in conflict gets NAK for either client.
            if let Some(ref row) = existing
                && row.in_conflict()
            {
                return (
                    LeaseDecision::Nak {
                        reason: "address-in-conflict",
                    },
                    Vec::new(),
                );
            }

            // Rule 5: admin Release (RESET) NAKs the next renewal.
            if let Some(ref row) = existing
                && row.state == LeaseState::Reset
                && row.client.as_ref() == Some(&client)
            {
                return (
                    LeaseDecision::Nak {
                        reason: "admin-reset",
                    },
                    Vec::new(),
                );
            }

            // Rule 9: out-of-range, excluded, or reserved for another client -> NAK.
            if !pool.valid_for(addr, &client) {
                return (
                    LeaseDecision::Nak {
                        reason: "out-of-range-or-excluded",
                    },
                    Vec::new(),
                );
            }

            // Active for a DIFFERENT client: mark in conflict (rule 4 & rule 8) and NAK!
            // Outside Wl, also trip the single-node old-store detector.
            if let Some(ref row) = existing
                && row.is_active(now)
                && row.client.as_ref() != Some(&client)
            {
                let holder = row.client.clone();
                let (stamp, ord) = book.next_stamp(node);
                let mut conflicted = row.clone();
                conflicted.conflict = Some(client.clone());
                conflicted.stamp = stamp;
                conflicted.ord = ord;
                let until =
                    book.record_reuse(addr, conflicted.e.max(conflicted.p), now, conflicted.h);
                book.rows.insert(addr, conflicted.clone());
                fx.push(LeaseEffect::CommitRow(conflicted));
                fx.push(LeaseEffect::SetReuse { addr, until });
                if !in_wait {
                    book.detector_paused = true;
                    fx.push(LeaseEffect::DetectorTriggered {
                        addr,
                        client,
                        existing_holder: holder,
                    });
                }
                return (
                    LeaseDecision::Nak {
                        reason: "address-in-conflict",
                    },
                    core::mem::take(fx),
                );
            }

            // During Wl (or unchecked): rule 4 allows renewing RENEWING/REBINDING up to MCLT when
            // not ACTIVE for another client and not in conflict.
            if in_wait {
                if existing
                    .as_ref()
                    .is_some_and(|r| r.state == LeaseState::Abandoned)
                {
                    return (
                        LeaseDecision::Nak {
                            reason: "abandoned",
                        },
                        Vec::new(),
                    );
                }
                let dur = pool.mclt_ms.min(pool.lease_ms);
                let (lease_secs, t1_secs, t2_secs) =
                    commit_grant(node, book, pool, addr, client, dur, hostname, now, fx);
                return (
                    LeaseDecision::Ack {
                        addr,
                        lease_secs,
                        t1_secs,
                        t2_secs,
                        renewed_in_wait: true,
                    },
                    core::mem::take(fx),
                );
            }

            // Normal running (no wait): check whether the store knows this client holds the lease.
            match existing {
                Some(ref row) if row.state == LeaseState::Abandoned => (
                    LeaseDecision::Nak {
                        reason: "abandoned",
                    },
                    Vec::new(),
                ),
                Some(ref row) if row.client.as_ref() == Some(&client) && row.is_active(now) => {
                    // Single node (empty set): extends up to L.
                    let (lease_secs, t1_secs, t2_secs) = commit_grant(
                        node,
                        book,
                        pool,
                        addr,
                        client,
                        pool.lease_ms,
                        hostname,
                        now,
                        fx,
                    );
                    (
                        LeaseDecision::Ack {
                            addr,
                            lease_secs,
                            t1_secs,
                            t2_secs,
                            renewed_in_wait: false,
                        },
                        core::mem::take(fx),
                    )
                }
                // Store shows FREE, absent, or non-active/other holder outside Wl: single-node
                // old-store detector fires (rule 6 "What the comparison cannot see"), pausing first
                // grants & reuse while safely extending this rebinding/renewing client up to MCLT.
                other => {
                    let existing_holder = other.and_then(|r| r.client);
                    book.detector_paused = true;
                    fx.push(LeaseEffect::DetectorTriggered {
                        addr,
                        client: client.clone(),
                        existing_holder,
                    });
                    let dur = pool.mclt_ms.min(pool.lease_ms);
                    let (lease_secs, t1_secs, t2_secs) =
                        commit_grant(node, book, pool, addr, client, dur, hostname, now, fx);
                    (
                        LeaseDecision::Ack {
                            addr,
                            lease_secs,
                            t1_secs,
                            t2_secs,
                            renewed_in_wait: true,
                        },
                        core::mem::take(fx),
                    )
                }
            }
        }
    }
}

/// Active-holder status for a requested address in cluster lease rules (rule 4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HolderMatch {
    /// Stored row is ACTIVE at `now` for the requesting client.
    SameClient,
    /// Stored row is ACTIVE at `now` for a different client.
    OtherClient,
    /// No ACTIVE row at `now`.
    NoneActive,
}

/// Inputs to [`decide_cluster_request`] (rules 4, 5, 8, 9).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[allow(clippy::struct_excessive_bools)]
pub struct ClusterRequestInput {
    /// Whether the requested address falls inside an active pool range (rule 9).
    pub in_range: bool,
    /// Whether the address is currently in conflict with an active reuse deadline (rules 4, 8).
    pub in_conflict: bool,
    /// Whether the store is checked, current, and not in `Wl` (`full` mode).
    pub full_store: bool,
    /// Whether the active holds contact (rule 3 (a) or (b)).
    pub has_contact: bool,
    /// Whether the active holds the full right to grant (rule 3).
    pub has_right: bool,
    /// Whether the address satisfies rule 5 reuse eligibility for this client.
    pub reusable: bool,
    /// RFC 2131 request state.
    pub kind: RequestKind,
    /// Current active-holder status in the store.
    pub holder: HolderMatch,
}

/// Pure decision returned by [`decide_cluster_request`] (rules 4, 5, 8, 9).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ClusterRequestAction {
    /// Rule 9: address outside configured ranges -> send NAK.
    NakOutsideRange,
    /// Rules 4 & 8: address in conflict -> send NAK to either client.
    NakConflict,
    /// Rule 4: address held by another client -> send NAK; when `mark_conflict` is true, also
    /// mark the row in conflict (unchecked renewal saw another holder).
    NakOtherHolder {
        /// Whether to record a conflict on the row.
        mark_conflict: bool,
    },
    /// Rule 4: extend the client's lease (`restricted = true` caps at MCLT).
    Extend {
        /// True when extending under restricted renewal rules (unchecked/not-current/in-Wl).
        restricted: bool,
    },
    /// Rule 4: first grant (requires right + reusable; ends at most `min(MCLT, L)`).
    FirstGrant,
    /// Send no reply (rule 4 decision 16(a) no contact, or rule 5 wait / not reusable).
    Silent,
}

/// Rule 5: whether `addr` can be allocated or reused for `client` at `now`.
///
/// The same client gets its own non-ABANDONED address back without waiting for the reuse deadline.
pub fn reusable_for_address(
    row_active: bool,
    in_conflict: bool,
    same_client_not_abandoned: bool,
    reuse_until: Option<BootMs>,
    now: BootMs,
) -> bool {
    if row_active || in_conflict {
        return false;
    }
    if same_client_not_abandoned {
        return true;
    }
    reuse_until.is_none_or(|u| u.reached(now))
}

/// Rules 4, 5, 8, and 9: decides how an answering cluster active handles a `DHCPREQUEST`.
pub fn decide_cluster_request(input: ClusterRequestInput) -> ClusterRequestAction {
    decide_cluster_request_with_mut(input, SimMut::NONE)
}

/// [`decide_cluster_request`] with optional simulator mutation hooks (`ExtendWithoutContact`,
/// `UncheckedExtendsAnyKind`).
pub fn decide_cluster_request_with_mut(
    input: ClusterRequestInput,
    mu: SimMut,
) -> ClusterRequestAction {
    if !input.in_range {
        return ClusterRequestAction::NakOutsideRange;
    }
    if input.in_conflict {
        return ClusterRequestAction::NakConflict;
    }
    let renewal = matches!(input.kind, RequestKind::Renewing | RequestKind::Rebinding);
    let can_extend = input.has_contact || dhcp_mutated!(mu, ExtendWithoutContact);
    match input.holder {
        HolderMatch::SameClient => {
            if !can_extend {
                return ClusterRequestAction::Silent;
            }
            let restricted = !input.full_store;
            if restricted && !renewal && !dhcp_mutated!(mu, UncheckedExtendsAnyKind) {
                return ClusterRequestAction::Silent;
            }
            ClusterRequestAction::Extend { restricted }
        }
        HolderMatch::OtherClient => ClusterRequestAction::NakOtherHolder {
            mark_conflict: !input.full_store && renewal,
        },
        HolderMatch::NoneActive => {
            if renewal && !input.full_store {
                if !can_extend {
                    return ClusterRequestAction::Silent;
                }
                ClusterRequestAction::Extend { restricted: true }
            } else if input.has_right && input.reusable {
                ClusterRequestAction::FirstGrant
            } else {
                ClusterRequestAction::Silent
            }
        }
    }
}

/// Outcome of deciding a cluster `DHCPRELEASE` or `DHCPDECLINE` (rules 5 and 9).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ClusterReleaseAction {
    /// Ignore the message (forged/wrong holder, no contact, or unreadable store).
    Ignore,
    /// Commit the state change (`Released` or `Abandoned`).
    Apply {
        /// State written to the lease row.
        new_state: LeaseState,
        /// Minimum reuse deadline for `ABANDONED` (`now + 10 min`, rule 5), if applicable.
        abandon_until: Option<BootMs>,
        /// True only under the `ReleaseFreesNow` mutation (frees reuse wait immediately).
        free_now: bool,
    },
}

/// Rules 5 and 9: decides whether a `DHCPRELEASE` or `DHCPDECLINE` takes effect on a cluster
/// active.
#[allow(clippy::fn_params_excessive_bools)]
pub fn decide_cluster_release(
    holder_matches: bool,
    has_contact: bool,
    is_single: bool,
    store_ok: bool,
    decline: bool,
    now: BootMs,
) -> ClusterReleaseAction {
    decide_cluster_release_with_mut(
        holder_matches,
        has_contact,
        is_single,
        store_ok,
        decline,
        now,
        SimMut::NONE,
    )
}

/// [`decide_cluster_release`] with optional simulator mutation hooks (`ReleaseFromAnyone`,
/// `NoAbandonWait`, `ReleaseFreesNow`).
#[allow(clippy::fn_params_excessive_bools)]
pub fn decide_cluster_release_with_mut(
    holder_matches: bool,
    has_contact: bool,
    is_single: bool,
    store_ok: bool,
    decline: bool,
    now: BootMs,
    mu: SimMut,
) -> ClusterReleaseAction {
    let counts = holder_matches || dhcp_mutated!(mu, ReleaseFromAnyone);
    if !counts || (!has_contact && !is_single) || !store_ok {
        return ClusterReleaseAction::Ignore;
    }
    let new_state = if decline {
        LeaseState::Abandoned
    } else {
        LeaseState::Released
    };
    let abandon_until = if decline && !dhcp_mutated!(mu, NoAbandonWait) {
        Some(now.plus(ABANDON_MS))
    } else {
        None
    };
    let free_now = !decline && dhcp_mutated!(mu, ReleaseFreesNow);
    ClusterReleaseAction::Apply {
        new_state,
        abandon_until,
        free_now,
    }
}

/// Live cluster safety context supplied by the cluster DHCP engine to [`handle_cluster_request`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[allow(clippy::struct_excessive_bools)] // flat snapshot of independent rule 1–6 predicates
pub struct ClusterLeaseContext {
    /// Rule 1: true only when this node is the cluster primary and the record names it active.
    pub is_active: bool,
    /// Rule 3(a): true when every peer in `set` has freshly acknowledged us.
    pub contact_a: bool,
    /// Rule 3: true when contact (a) or contact (b) holds and no same-epoch rival record exists.
    pub has_contact: bool,
    /// Rule 3: true when active, has contact, checked, current, and no wait (`W`/`Wl`) runs.
    pub has_right: bool,
    /// Rule 6: true when store is checked (confirmed by every eligible member or Wl elapsed).
    pub checked: bool,
    /// Rule 6: true when store holds every announced write.
    pub current: bool,
    /// Rule 6: true when store is checked, current, and not in `Wl`.
    pub full_store: bool,
    /// Rule 8: true when the local SQLite lease store is readable.
    pub store_ok: bool,
    /// Effective MCLT from the serving record (ms).
    pub mclt_ms: DurMs,
    /// Effective lease cap from the serving record (ms).
    pub lease_ms: DurMs,
}

/// REQ: CLU-903, OPS-008 (T51.7; rules 1, 3, 4, 5, 8, 9) — processes one client DHCPv4 packet
/// under the cluster rules proved by `wrendns-dhcp-sim`.
///
/// Calls the exact same pure decision functions (`decide_cluster_request`,
/// `decide_cluster_release`, `reusable_for_address`, `ext_end`) driven by the
/// 20,000-schedule simulator. `back_bound_for` computes rule 4's `*B*ack` for the stored row when
/// extending an existing lease (`Some(None)` = empty set, `Some(Some(b))` = bound `b`, `None` =
/// not yet acknowledged by all peers).
#[must_use]
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn handle_cluster_request<F>(
    node: &mut NodeState,
    book: &mut LeaseBook,
    pool: &PoolDef,
    server_ip: Ipv4Addr,
    req: ClientRequest,
    cluster: ClusterLeaseContext,
    back_bound_for: F,
    now: BootMs,
) -> (LeaseDecision, Vec<LeaseEffect>)
where
    F: FnOnce(Option<&LeaseRow>) -> Option<Option<BootMs>>,
{
    book.offers.prune(now);
    let mut fx = Vec::new();
    // Rule 1: only the active node answers DHCP clients.
    if !cluster.is_active {
        return (
            LeaseDecision::Silent {
                reason: "not-active",
            },
            fx,
        );
    }

    match req {
        ClientRequest::Discover {
            client, requested, ..
        } => {
            if !cluster.has_right {
                return (
                    LeaseDecision::Silent {
                        reason: if cluster.has_contact {
                            "no-right"
                        } else {
                            "no-contact"
                        },
                    },
                    fx,
                );
            }
            let Some(addr) = pick_address(
                pool,
                &client,
                requested,
                &book.rows,
                &book.reuse,
                &book.offers,
                now,
            ) else {
                return (
                    LeaseDecision::Silent {
                        reason: "pool-full",
                    },
                    fx,
                );
            };
            if !book.offers.record(addr, client, now) {
                return (
                    LeaseDecision::Silent {
                        reason: "offer-cap-reached",
                    },
                    fx,
                );
            }
            let first_dur = cluster.mclt_ms.min(pool.mclt_ms).min(pool.lease_ms);
            let (lease_secs, t1_secs, t2_secs) = pool.reply_timers(first_dur);
            (
                LeaseDecision::Offer {
                    addr,
                    lease_secs,
                    t1_secs,
                    t2_secs,
                },
                fx,
            )
        }
        ClientRequest::Request {
            client,
            kind,
            ciaddr,
            requested,
            server_id,
            hostname,
        } => {
            if kind == RequestKind::Selecting && server_id != Some(server_ip) {
                return (
                    LeaseDecision::Silent {
                        reason: "other-server-selected",
                    },
                    fx,
                );
            }
            let addr_opt = match kind {
                RequestKind::Selecting | RequestKind::InitReboot => requested,
                RequestKind::Renewing | RequestKind::Rebinding => ciaddr.or(requested),
            };
            let Some(addr) = addr_opt else {
                return (
                    LeaseDecision::Nak {
                        reason: "missing-address",
                    },
                    fx,
                );
            };

            let existing = book.rows.get(&addr).cloned();

            // Admin Release (RESET) NAKs the client's next renewal when contact holds.
            if cluster.has_contact
                && matches!(kind, RequestKind::Renewing | RequestKind::Rebinding)
                && let Some(ref row) = existing
                && row.state == LeaseState::Reset
                && row.client.as_ref() == Some(&client)
            {
                return (
                    LeaseDecision::Nak {
                        reason: "admin-reset",
                    },
                    fx,
                );
            }

            let in_range = pool.valid_for(addr, &client);
            let reuse_at = book.reuse.get(&addr).copied();
            let in_conflict = in_range
                && existing.as_ref().is_some_and(LeaseRow::in_conflict)
                && reuse_at.is_some_and(|u| !u.reached(now));
            let holder = if in_range {
                match existing.as_ref().filter(|r| r.is_active(now)) {
                    Some(row) if row.client.as_ref() == Some(&client) => HolderMatch::SameClient,
                    Some(_) => HolderMatch::OtherClient,
                    None => HolderMatch::NoneActive,
                }
            } else {
                HolderMatch::NoneActive
            };
            let offer_ok = book
                .offers
                .get(addr, now)
                .is_none_or(|o| o.client == client);
            let row_active = existing.as_ref().is_some_and(|r| r.is_active(now));
            let same_client_not_abandoned = existing.as_ref().is_some_and(|r| {
                r.client.as_ref() == Some(&client) && r.state != LeaseState::Abandoned
            });
            let reusable = cluster.has_right
                && in_range
                && !in_conflict
                && offer_ok
                && reusable_for_address(
                    row_active,
                    in_conflict,
                    same_client_not_abandoned,
                    reuse_at,
                    now,
                );

            let action = decide_cluster_request(ClusterRequestInput {
                in_range,
                in_conflict,
                full_store: cluster.full_store,
                has_contact: cluster.has_contact,
                has_right: cluster.has_right,
                reusable,
                kind,
                holder,
            });

            match action {
                ClusterRequestAction::NakOutsideRange => (
                    LeaseDecision::Nak {
                        reason: "out-of-range-or-excluded",
                    },
                    fx,
                ),
                ClusterRequestAction::NakConflict => (
                    LeaseDecision::Nak {
                        reason: "address-in-conflict",
                    },
                    fx,
                ),
                ClusterRequestAction::NakOtherHolder { mark_conflict } => {
                    if mark_conflict && let Some(row) = existing {
                        let (stamp, ord) = book.next_stamp(node);
                        let mut conflicted = row;
                        conflicted.conflict = Some(client);
                        conflicted.stamp = stamp;
                        conflicted.ord = ord;
                        let until = book
                            .record_reuse(addr, conflicted.e.max(conflicted.p), now, conflicted.h)
                            .max(now.plus(1));
                        book.reuse.insert(addr, until);
                        book.rows.insert(addr, conflicted.clone());
                        fx.push(LeaseEffect::CommitRow(conflicted));
                        fx.push(LeaseEffect::SetReuse { addr, until });
                    }
                    (
                        LeaseDecision::Nak {
                            reason: "address-held-by-other",
                        },
                        fx,
                    )
                }
                ClusterRequestAction::FirstGrant => {
                    let dur = cluster.mclt_ms.min(pool.mclt_ms).min(pool.lease_ms);
                    let (lease_secs, t1_secs, t2_secs) =
                        commit_grant(node, book, pool, addr, client, dur, hostname, now, &mut fx);
                    (
                        LeaseDecision::Ack {
                            addr,
                            lease_secs,
                            t1_secs,
                            t2_secs,
                            renewed_in_wait: false,
                        },
                        fx,
                    )
                }
                ClusterRequestAction::Extend { restricted } => {
                    let back = back_bound_for(existing.as_ref());
                    let mclt = cluster.mclt_ms.min(pool.mclt_ms);
                    let desired_lease = pool.lease_ms.min(cluster.lease_ms);
                    let target_e = ext_end(
                        now,
                        mclt,
                        desired_lease,
                        restricted,
                        cluster.checked,
                        cluster.current,
                        cluster.contact_a,
                        back,
                    );
                    let dur = target_e.since(now).max(1_000);
                    let (lease_secs, t1_secs, t2_secs) =
                        commit_grant(node, book, pool, addr, client, dur, hostname, now, &mut fx);
                    (
                        LeaseDecision::Ack {
                            addr,
                            lease_secs,
                            t1_secs,
                            t2_secs,
                            renewed_in_wait: restricted || node.book.any_running(now),
                        },
                        fx,
                    )
                }
                ClusterRequestAction::Silent => (
                    LeaseDecision::Silent {
                        reason: if !cluster.has_contact {
                            "no-contact"
                        } else if !cluster.has_right {
                            "no-right"
                        } else {
                            "not-reusable"
                        },
                    },
                    fx,
                ),
            }
        }
        ClientRequest::Release { client, ciaddr } => {
            let existing = book.rows.get(&ciaddr).cloned();
            let holder_matches = existing
                .as_ref()
                .is_some_and(|r| r.client.as_ref() == Some(&client) && r.is_active(now));
            if let ClusterReleaseAction::Apply { .. } = decide_cluster_release(
                holder_matches,
                cluster.has_contact,
                false,
                cluster.store_ok,
                false,
                now,
            ) && let Some(row_prev) = existing
            {
                let (stamp, ord) = book.next_stamp(node);
                let row = LeaseRow {
                    state: LeaseState::Released,
                    e: now,
                    stamp,
                    ord,
                    ..row_prev
                };
                let until = book.record_reuse(ciaddr, row_prev.e.max(row_prev.p), now, row_prev.h);
                book.rows.insert(ciaddr, row.clone());
                fx.push(LeaseEffect::CommitRow(row));
                fx.push(LeaseEffect::SetReuse {
                    addr: ciaddr,
                    until,
                });
            }
            (LeaseDecision::Silent { reason: "release" }, fx)
        }
        ClientRequest::Decline { client, addr } => {
            let holds_lease = book
                .rows
                .get(&addr)
                .is_some_and(|r| r.client.as_ref() == Some(&client) && r.is_active(now));
            let holds_offer = book
                .offers
                .get(addr, now)
                .is_some_and(|o| o.client == client);
            if let ClusterReleaseAction::Apply { .. } = decide_cluster_release(
                holds_lease || holds_offer,
                cluster.has_contact,
                false,
                cluster.store_ok,
                true,
                now,
            ) {
                mark_abandoned(node, book, pool, addr, "decline", now, &mut fx);
            }
            (LeaseDecision::Silent { reason: "decline" }, fx)
        }
        ClientRequest::Inform { .. } => {
            if cluster.has_contact {
                (LeaseDecision::InformAck, fx)
            } else {
                (
                    LeaseDecision::Silent {
                        reason: "no-contact",
                    },
                    fx,
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::start::{Beside, RecordRead, StartConfig, StartInput, StoreRead, start};
    use crate::types::{ABANDON_MS, HOUR, MIN, NodeRecord};

    const SERVER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    fn pool() -> PoolDef {
        PoolDef {
            name: "lan".into(),
            network: Ipv4Addr::new(192, 0, 2, 0),
            prefix: 24,
            range_start: Ipv4Addr::new(192, 0, 2, 100),
            range_end: Ipv4Addr::new(192, 0, 2, 102),
            exclusions: vec![],
            reservations: BTreeMap::new(),
            lease_ms: 24 * HOUR,
            mclt_ms: 15 * MIN,
            t1_ms: None,
            t2_ms: None,
            relay_agents: Vec::new(),
        }
    }

    fn fresh_node(now: i64) -> NodeState {
        start(StartInput {
            node: 0,
            now: BootMs::new(now),
            fresh_gen: 1,
            store: StoreRead::Absent,
            record: RecordRead::Absent,
            beside: Beside::default(),
            config: StartConfig {
                lease: 24 * HOUR,
                mclt: 15 * MIN,
                prev_lease: None,
                prev_mclt: None,
            },
        })
        .state
    }

    fn lost_store_node(now: i64) -> NodeState {
        start(StartInput {
            node: 0,
            now: BootMs::new(now),
            fresh_gen: 2,
            store: StoreRead::Absent,
            record: RecordRead::Present(Box::new(NodeRecord::single(0, 1, 15 * MIN, 24 * HOUR))),
            beside: Beside::default(),
            config: StartConfig {
                lease: 24 * HOUR,
                mclt: 15 * MIN,
                prev_lease: None,
                prev_mclt: None,
            },
        })
        .state
    }

    fn mac(n: u8) -> ClientKey {
        ClientKey::Mac([2, 0, 0, 0, 0, n])
    }

    /// REQ: OPS-008 - a pool without T1 and T2 sends the timers that replies have always carried:
    /// half the lease, and seven times its whole eighths.
    #[test]
    fn ops_008_default_timers_are_unchanged() {
        let pool = pool();
        assert_eq!((pool.t1_ms, pool.t2_ms), (None, None));
        for l in (8..200_000u32).chain([2_592_000]) {
            assert_eq!(
                pool.reply_timers(i64::from(l) * 1000),
                (l, l / 2, l / 8 * 7)
            );
        }
    }

    /// REQ: OPS-008 - whatever a stored pool says, T1 < T2 < lease; a bad pair gives the defaults,
    /// and a lease shorter than the pool's uses them too.
    #[test]
    fn ops_008_bad_timers_fall_back_to_the_defaults() {
        let mut pool = pool();
        let lease_ms = pool.lease_ms;
        let l = u32::try_from(lease_ms / 1000).unwrap();
        let defaults = (l, l / 2, l / 8 * 7);
        for (t1, t2) in [
            (Some(l - 1), None),
            (None, Some(l / 4)),
            (Some(l), Some(l + 1)),
            (Some(20), Some(20)),
            (Some(30), Some(20)),
            (Some(10), Some(l)),
        ] {
            pool.t1_ms = t1.map(|s| i64::from(s) * 1000);
            pool.t2_ms = t2.map(|s| i64::from(s) * 1000);
            assert_eq!(pool.reply_timers(lease_ms), defaults, "{t1:?} {t2:?}");
        }
        (pool.t1_ms, pool.t2_ms) = (Some(10_000), Some(20_000));
        assert_eq!(pool.reply_timers(lease_ms), (l, 10, 20));
        let short = pool.reply_timers(lease_ms / 2);
        assert_eq!(short, (l / 2, l / 4, l / 2 / 8 * 7));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ops_008_lease_lifecycle() {
        let mut node = fresh_node(1_000);
        let mut book = LeaseBook::default();
        let p = pool();
        let c1 = mac(1);

        // DISCOVER -> OFFER with first-grant cap min(MCLT, L) = 900 s.
        let (d, fx) = handle_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Discover {
                client: c1.clone(),
                requested: None,
                hostname: None,
            },
            BootMs::new(1_000),
        );
        assert_eq!(fx.len(), 0);
        let LeaseDecision::Offer {
            addr, lease_secs, ..
        } = d
        else {
            panic!("expected offer, got {d:?}");
        };
        assert_eq!(addr, Ipv4Addr::new(192, 0, 2, 100));
        assert_eq!(lease_secs, 900);

        // REQUEST (SELECTING) -> ACK capped at MCLT (900 s) on first grant.
        let (d, fx) = handle_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Request {
                client: c1.clone(),
                kind: RequestKind::Selecting,
                ciaddr: None,
                requested: Some(addr),
                server_id: Some(SERVER_IP),
                hostname: Some("laptop".into()),
            },
            BootMs::new(2_000),
        );
        assert!(matches!(
            d,
            LeaseDecision::Ack {
                addr: a,
                lease_secs: 900,
                renewed_in_wait: false,
                ..
            } if a == addr
        ));
        assert!(fx.iter().any(|e| matches!(e, LeaseEffect::CommitRow(_))));
        assert!(
            fx.iter().any(
                |e| matches!(e, LeaseEffect::SetHostname { name: Some(n), .. } if n == "laptop")
            )
        );

        // RENEWING -> extends up to full L (86400 s) on a checked single node.
        let (d, _) = handle_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Request {
                client: c1.clone(),
                kind: RequestKind::Renewing,
                ciaddr: Some(addr),
                requested: None,
                server_id: None,
                hostname: None,
            },
            BootMs::new(450_000),
        );
        assert!(matches!(
            d,
            LeaseDecision::Ack {
                lease_secs: 86_400,
                renewed_in_wait: false,
                ..
            }
        ));

        // RELEASE from holder marks RELEASED, keeps reuse deadline.
        let (d, _) = handle_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Release {
                client: c1.clone(),
                ciaddr: addr,
            },
            BootMs::new(500_000),
        );
        assert!(matches!(d, LeaseDecision::Silent { .. }));
        assert_eq!(
            book.rows.get(&addr).map(|r| r.state),
            Some(LeaseState::Released)
        );

        // Unknown client in INIT-REBOOT gets silence (section 8).
        let (d, _) = handle_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Request {
                client: mac(9),
                kind: RequestKind::InitReboot,
                ciaddr: None,
                requested: Some(Ipv4Addr::new(192, 0, 2, 102)),
                server_id: None,
                hostname: None,
            },
            BootMs::new(501_000),
        );
        assert!(matches!(d, LeaseDecision::Silent { .. }));
    }

    #[test]
    fn clu_903_no_first_grant_during_wl() {
        let mut node = lost_store_node(1_000);
        let mut book = LeaseBook::default();
        let p = pool();
        let (d, _) = handle_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Discover {
                client: mac(1),
                requested: None,
                hostname: None,
            },
            BootMs::new(2_000),
        );
        assert!(matches!(d, LeaseDecision::Silent { .. }));
        let (d2, _) = handle_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Request {
                client: mac(1),
                kind: RequestKind::InitReboot,
                ciaddr: None,
                requested: Some(Ipv4Addr::new(192, 0, 2, 100)),
                server_id: None,
                hostname: None,
            },
            BootMs::new(2_000),
        );
        assert!(matches!(d2, LeaseDecision::Silent { .. }));
    }

    #[test]
    fn clu_903_rebinding_renewed_during_wl() {
        let mut node = lost_store_node(1_000);
        let mut book = LeaseBook::default();
        let p = pool();
        let addr = Ipv4Addr::new(192, 0, 2, 100);
        let (d, fx) = handle_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Request {
                client: mac(1),
                kind: RequestKind::Rebinding,
                ciaddr: Some(addr),
                requested: None,
                server_id: None,
                hostname: None,
            },
            BootMs::new(2_000),
        );
        assert!(matches!(
            d,
            LeaseDecision::Ack {
                addr: a,
                lease_secs: 900,
                renewed_in_wait: true,
                ..
            } if a == addr
        ));
        assert!(fx.iter().any(|e| matches!(e, LeaseEffect::CommitRow(_))));
    }

    #[test]
    fn clu_903_takeover_waits_wl() {
        let mut node = fresh_node(1_000);
        let mut book = LeaseBook::default();
        let p = pool();
        let fx = begin_takeover(&mut node, BootMs::new(1_000));
        assert!(fx.iter().any(|e| matches!(
            e,
            Effect::StartWait {
                cause: WaitCause::NewRecord,
                ..
            }
        )));
        let (d, _) = handle_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Discover {
                client: mac(1),
                requested: None,
                hostname: None,
            },
            BootMs::new(2_000),
        );
        assert!(matches!(d, LeaseDecision::Silent { .. }));
        // Rebinding client of the old server is still renewed up to MCLT during takeover Wl.
        let (d2, _) = handle_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Request {
                client: mac(2),
                kind: RequestKind::Rebinding,
                ciaddr: Some(Ipv4Addr::new(192, 0, 2, 101)),
                requested: None,
                server_id: None,
                hostname: None,
            },
            BootMs::new(2_000),
        );
        assert!(matches!(
            d2,
            LeaseDecision::Ack {
                lease_secs: 900,
                renewed_in_wait: true,
                ..
            }
        ));
    }

    #[test]
    fn clu_903_conflict_naks_both() {
        let mut node = fresh_node(1_000);
        let mut book = LeaseBook::default();
        let p = pool();
        let addr = Ipv4Addr::new(192, 0, 2, 100);
        // Grant addr to mac(1).
        let _ = handle_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Request {
                client: mac(1),
                kind: RequestKind::Selecting,
                ciaddr: None,
                requested: Some(addr),
                server_id: Some(SERVER_IP),
                hostname: None,
            },
            BootMs::new(2_000),
        );
        // mac(2) tries to renew the same active address -> conflict + NAK.
        let (d2, _) = handle_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Request {
                client: mac(2),
                kind: RequestKind::Renewing,
                ciaddr: Some(addr),
                requested: None,
                server_id: None,
                hostname: None,
            },
            BootMs::new(3_000),
        );
        assert!(matches!(d2, LeaseDecision::Nak { .. }));
        assert!(book.rows.get(&addr).is_some_and(LeaseRow::in_conflict));
        // mac(1) also gets NAK now that the address is in conflict.
        let (d1, _) = handle_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Request {
                client: mac(1),
                kind: RequestKind::Renewing,
                ciaddr: Some(addr),
                requested: None,
                server_id: None,
                hostname: None,
            },
            BootMs::new(4_000),
        );
        assert!(matches!(d1, LeaseDecision::Nak { .. }));
    }

    #[test]
    fn clu_903_conflict_seen_marks_abandoned() {
        let mut node = fresh_node(1_000);
        let mut book = LeaseBook::default();
        let p = pool();
        let addr = Ipv4Addr::new(192, 0, 2, 100);
        let fx = observe_conflict(
            &mut node,
            &mut book,
            &p,
            addr,
            Some([0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]),
            "neighbour",
            BootMs::new(5_000),
        );
        assert!(fx.iter().any(|e| matches!(
            e,
            LeaseEffect::ConflictAbandoned {
                source: "neighbour",
                ..
            }
        )));
        let row = book.rows.get(&addr).expect("row written");
        assert_eq!(row.state, LeaseState::Abandoned);
        assert_eq!(row.client, None);
        assert_eq!(
            book.reuse.get(&addr),
            Some(&BootMs::new(5_000 + ABANDON_MS))
        );
        // Not handed out before ABANDON_MS passes.
        assert!(!address_available(
            &p,
            addr,
            &mac(1),
            &book.rows,
            &book.reuse,
            &book.offers,
            BootMs::new(5_000 + ABANDON_MS - 1)
        ));
        assert!(address_available(
            &p,
            addr,
            &mac(1),
            &book.rows,
            &book.reuse,
            &book.offers,
            BootMs::new(5_000 + ABANDON_MS)
        ));
    }

    #[test]
    fn clu_903_decline_from_holder_only() {
        let mut node = fresh_node(1_000);
        let mut book = LeaseBook::default();
        let p = pool();
        let addr = Ipv4Addr::new(192, 0, 2, 100);
        let _ = handle_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Request {
                client: mac(1),
                kind: RequestKind::Selecting,
                ciaddr: None,
                requested: Some(addr),
                server_id: Some(SERVER_IP),
                hostname: None,
            },
            BootMs::new(2_000),
        );
        // Forged DECLINE from mac(2) is ignored.
        let (_, fx) = handle_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Decline {
                client: mac(2),
                addr,
            },
            BootMs::new(3_000),
        );
        assert_eq!(fx.len(), 0);
        assert_eq!(
            book.rows.get(&addr).map(|r| r.state),
            Some(LeaseState::Active)
        );

        // Holder DECLINE marks ABANDONED with no client and waits >= 10 min.
        let (_, fx) = handle_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Decline {
                client: mac(1),
                addr,
            },
            BootMs::new(4_000),
        );
        assert!(fx.iter().any(|e| matches!(
            e,
            LeaseEffect::ConflictAbandoned {
                source: "decline",
                ..
            }
        )));
        assert_eq!(
            book.rows.get(&addr).map(|r| (r.state, r.client.clone())),
            Some((LeaseState::Abandoned, None))
        );
    }

    #[test]
    fn clu_903_reuse_wait_before_other_client() {
        let mut node = fresh_node(1_000);
        let mut book = LeaseBook::default();
        let mut p = pool();
        p.range_end = p.range_start; // single-address pool
        let addr = p.range_start;
        let _ = handle_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Request {
                client: mac(1),
                kind: RequestKind::Selecting,
                ciaddr: None,
                requested: Some(addr),
                server_id: Some(SERVER_IP),
                hostname: None,
            },
            BootMs::new(2_000),
        );
        let _ = handle_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Release {
                client: mac(1),
                ciaddr: addr,
            },
            BootMs::new(3_000),
        );
        let reuse_until = *book.reuse.get(&addr).expect("reuse deadline");
        // Another client cannot get the address before reuse_until.
        assert!(!address_available(
            &p,
            addr,
            &mac(2),
            &book.rows,
            &book.reuse,
            &book.offers,
            reuse_until.plus(-1)
        ));
        // Same client gets its own address back without waiting.
        assert!(address_available(
            &p,
            addr,
            &mac(1),
            &book.rows,
            &book.reuse,
            &book.offers,
            BootMs::new(4_000)
        ));
        // Another client gets it once reuse_until is reached.
        assert!(address_available(
            &p,
            addr,
            &mac(2),
            &book.rows,
            &book.reuse,
            &book.offers,
            reuse_until
        ));
    }

    #[test]
    fn clu_903_detector_pauses_first_grants() {
        let mut node = fresh_node(1_000);
        let mut book = LeaseBook::default();
        let p = pool();
        // Outside Wl, an unknown client sends RENEWING for a pool IP our store thinks is FREE.
        let (d, fx) = handle_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Request {
                client: mac(1),
                kind: RequestKind::Renewing,
                ciaddr: Some(Ipv4Addr::new(192, 0, 2, 100)),
                requested: None,
                server_id: None,
                hostname: None,
            },
            BootMs::new(2_000),
        );
        assert!(book.detector_paused);
        assert!(
            fx.iter()
                .any(|e| matches!(e, LeaseEffect::DetectorTriggered { .. }))
        );
        assert!(matches!(
            d,
            LeaseDecision::Ack {
                lease_secs: 900,
                renewed_in_wait: true,
                ..
            }
        ));
        // Subsequent DISCOVER for a new client is paused (Silent).
        let (d2, _) = handle_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Discover {
                client: mac(2),
                requested: None,
                hostname: None,
            },
            BootMs::new(3_000),
        );
        assert!(matches!(d2, LeaseDecision::Silent { .. }));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn clu_903_cluster_first_grant_mclt_and_renewal_respects_back_bound() {
        let mut node = fresh_node(1_000);
        let mut book = LeaseBook::default();
        let p = pool();
        let ctx = ClusterLeaseContext {
            is_active: true,
            contact_a: true,
            has_contact: true,
            has_right: true,
            checked: true,
            current: true,
            full_store: true,
            store_ok: true,
            mclt_ms: 15 * MIN,
            lease_ms: 24 * HOUR,
        };
        let now = BootMs::new(2_000);
        let (offer, _) = handle_cluster_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Discover {
                client: mac(1),
                requested: None,
                hostname: None,
            },
            ctx,
            |_| None,
            now,
        );
        let LeaseDecision::Offer {
            addr,
            lease_secs: 900,
            ..
        } = offer
        else {
            panic!("expected 900s MCLT offer, got {offer:?}");
        };
        let (ack, fx) = handle_cluster_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Request {
                client: mac(1),
                kind: RequestKind::Selecting,
                ciaddr: None,
                requested: Some(addr),
                server_id: Some(SERVER_IP),
                hostname: Some("laptop".into()),
            },
            ctx,
            |_| None,
            now.plus(100),
        );
        assert!(matches!(
            ack,
            LeaseDecision::Ack {
                lease_secs: 900,
                renewed_in_wait: false,
                ..
            }
        ));
        assert_ne!(fx, Vec::<LeaseEffect>::new());

        // Renewal BEFORE peers ack (back_bound = None) stays capped at MCLT (900 s).
        let t_renew = now.plus(7 * MIN);
        let (r1, _) = handle_cluster_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Request {
                client: mac(1),
                kind: RequestKind::Renewing,
                ciaddr: Some(addr),
                requested: None,
                server_id: None,
                hostname: None,
            },
            ctx,
            |_| None,
            t_renew,
        );
        assert!(matches!(
            r1,
            LeaseDecision::Ack {
                lease_secs: 900,
                ..
            }
        ));

        // Renewal AFTER peers ack (back_bound = row.p) extends to full 24h lease (86400 s).
        let t_renew2 = t_renew.plus(7 * MIN);
        let (r2, _) = handle_cluster_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Request {
                client: mac(1),
                kind: RequestKind::Renewing,
                ciaddr: Some(addr),
                requested: None,
                server_id: None,
                hostname: None,
            },
            ctx,
            |row| Some(row.map(|r| r.p)),
            t_renew2,
        );
        assert!(matches!(
            r2,
            LeaseDecision::Ack {
                lease_secs: 86_400,
                renewed_in_wait: false,
                ..
            }
        ));
    }

    #[test]
    fn clu_903_cluster_partitioned_active_extends_no_lease_decision_16() {
        let mut node = fresh_node(1_000);
        let mut book = LeaseBook::default();
        let p = pool();
        let healthy = ClusterLeaseContext {
            is_active: true,
            contact_a: true,
            has_contact: true,
            has_right: true,
            checked: true,
            current: true,
            full_store: true,
            store_ok: true,
            mclt_ms: 15 * MIN,
            lease_ms: 24 * HOUR,
        };
        let ip = Ipv4Addr::new(192, 0, 2, 100);
        let _ = handle_cluster_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Request {
                client: mac(1),
                kind: RequestKind::Selecting,
                ciaddr: None,
                requested: Some(ip),
                server_id: Some(SERVER_IP),
                hostname: None,
            },
            healthy,
            |_| None,
            BootMs::new(2_000),
        );
        let end_before = book.rows[&ip].e;

        // Partitioned active loses contact (has_contact = false): both RENEWING and REBINDING stay
        // silent and never advance the lease end (ADR-1132 decision 16(a), T51.7 AC2a).
        let partitioned = ClusterLeaseContext {
            has_contact: false,
            has_right: false,
            ..healthy
        };
        for kind in [RequestKind::Renewing, RequestKind::Rebinding] {
            let (d, fx) = handle_cluster_request(
                &mut node,
                &mut book,
                &p,
                SERVER_IP,
                ClientRequest::Request {
                    client: mac(1),
                    kind,
                    ciaddr: Some(ip),
                    requested: None,
                    server_id: None,
                    hostname: None,
                },
                partitioned,
                |row| Some(row.map(|r| r.p)),
                BootMs::new(500_000),
            );
            assert!(matches!(
                d,
                LeaseDecision::Silent {
                    reason: "no-contact"
                }
            ));
            assert_eq!(fx, Vec::<LeaseEffect>::new());
            assert_eq!(book.rows[&ip].e, end_before);
        }
    }

    #[test]
    fn clu_903_cluster_unchecked_renews_at_mclt_and_blocks_new_grants() {
        let mut node = fresh_node(1_000);
        let mut book = LeaseBook::default();
        let p = pool();
        let unchecked = ClusterLeaseContext {
            is_active: true,
            contact_a: false,
            has_contact: true,
            has_right: false,
            checked: false,
            current: true,
            full_store: false,
            store_ok: true,
            mclt_ms: 15 * MIN,
            lease_ms: 24 * HOUR,
        };
        let now = BootMs::new(2_000);
        // New client gets nothing while unchecked / in Wl.
        let (d_new, fx_new) = handle_cluster_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Discover {
                client: mac(2),
                requested: None,
                hostname: None,
            },
            unchecked,
            |_| None,
            now,
        );
        assert!(matches!(
            d_new,
            LeaseDecision::Silent { reason: "no-right" }
        ));
        assert_eq!(fx_new, Vec::<LeaseEffect>::new());

        // Existing client rebinding is renewed at MCLT even with an empty unchecked store.
        let ip = Ipv4Addr::new(192, 0, 2, 100);
        let (d_rebind, fx_rebind) = handle_cluster_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Request {
                client: mac(1),
                kind: RequestKind::Rebinding,
                ciaddr: Some(ip),
                requested: None,
                server_id: None,
                hostname: None,
            },
            unchecked,
            |_| None,
            now,
        );
        assert!(matches!(
            d_rebind,
            LeaseDecision::Ack {
                lease_secs: 900,
                renewed_in_wait: true,
                ..
            }
        ));
        assert_ne!(fx_rebind, Vec::<LeaseEffect>::new());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn clu_903_cluster_conflict_naks_and_marks_row_in_conflict() {
        let mut node = fresh_node(1_000);
        let mut book = LeaseBook::default();
        let p = pool();
        let ctx = ClusterLeaseContext {
            is_active: true,
            contact_a: true,
            has_contact: true,
            has_right: true,
            checked: true,
            current: true,
            full_store: true,
            store_ok: true,
            mclt_ms: 15 * MIN,
            lease_ms: 24 * HOUR,
        };
        let ip = Ipv4Addr::new(192, 0, 2, 100);
        let _ = handle_cluster_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Request {
                client: mac(1),
                kind: RequestKind::Selecting,
                ciaddr: None,
                requested: Some(ip),
                server_id: Some(SERVER_IP),
                hostname: None,
            },
            ctx,
            |_| None,
            BootMs::new(2_000),
        );
        // With full_store = true, another client claiming mac(1)'s active IP receives a clean NAK.
        let (d_full, fx_full) = handle_cluster_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Request {
                client: mac(2),
                kind: RequestKind::Rebinding,
                ciaddr: Some(ip),
                requested: None,
                server_id: None,
                hostname: None,
            },
            ctx,
            |_| None,
            BootMs::new(3_000),
        );
        assert!(matches!(d_full, LeaseDecision::Nak { .. }));
        assert_eq!(fx_full, Vec::<LeaseEffect>::new());
        assert!(!book.rows[&ip].in_conflict());

        // With full_store = false (e.g. unchecked / Wl), a second client claiming an active IP
        // marks the row in conflict AND NAKs both clients (rule 4 / rule 8).
        let not_full = ClusterLeaseContext {
            full_store: false,
            has_right: false,
            ..ctx
        };
        let (d, fx) = handle_cluster_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Request {
                client: mac(2),
                kind: RequestKind::Rebinding,
                ciaddr: Some(ip),
                requested: None,
                server_id: None,
                hostname: None,
            },
            not_full,
            |_| None,
            BootMs::new(3_500),
        );
        assert!(matches!(d, LeaseDecision::Nak { .. }));
        assert_ne!(fx, Vec::<LeaseEffect>::new());
        assert!(book.rows[&ip].in_conflict());
        // Original holder now also gets NAK because the row is in conflict.
        let (d_orig, _) = handle_cluster_request(
            &mut node,
            &mut book,
            &p,
            SERVER_IP,
            ClientRequest::Request {
                client: mac(1),
                kind: RequestKind::Renewing,
                ciaddr: Some(ip),
                requested: None,
                server_id: None,
                hostname: None,
            },
            ctx,
            |_| None,
            BootMs::new(4_000),
        );
        assert!(matches!(
            d_orig,
            LeaseDecision::Nak {
                reason: "address-in-conflict"
            }
        ));
    }
}
