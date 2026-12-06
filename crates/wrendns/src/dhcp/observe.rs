// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-905, OPS-008, CLU-903 (T51.3 stage 2, ADR-1132) - listen-only DHCP observations:
//! passive other-server detection (SELECTING), REBINDING/INIT-REBOOT claims, conflict observations
//! (kernel neighbour table, DNS client addresses at privacy levels 0-1 only, DECLINE), router
//! DHCP-on overlap observations, and listen-only "what WrenDNS would have done" records.
//!
//! Stage 2 records conflicts and claims as observations only; no lease row changes in this stage.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use wrendns_config::DhcpConfig;
use wrendns_dhcp::rules::pick::PoolDef;
use wrendns_dhcp::status::ServerSeen;
use wrendns_dhcp::types::{BootMs, ClientKey, LeaseRow};
use wrendns_dhcp::wire::{MessageType, Packet};
use wrendns_net::Neighbor;
use wrendns_store::dhcp::Observation as StoreObservation;

/// Maximum foreign servers tracked in memory.
const MAX_SERVERS: usize = 256;
/// Maximum conflict observations tracked in memory.
const MAX_CONFLICTS: usize = 1024;
/// Maximum client claims (REBINDING / INIT-REBOOT) tracked in memory.
const MAX_CLAIMS: usize = 1024;
/// Maximum recent "would-have-done" entries kept in memory.
const MAX_WOULD_HAVE: usize = 256;
/// Cooldown before persisting a duplicate observation row for an already-seen server/conflict/claim.
const OBS_COOLDOWN_MS: i64 = 60_000;

/// Another DHCPv4 server passively observed on a pool's network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ServerSeenRecord {
    pub(crate) pool: String,
    pub(crate) server: Ipv4Addr,
    pub(crate) last_seen: BootMs,
    pub(crate) count: u64,
}

/// A conflict observation on a pool address (neighbour table, DNS clients, or DECLINE).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ConflictRecord {
    pub(crate) pool: String,
    pub(crate) ip: Ipv4Addr,
    pub(crate) source: String,
    pub(crate) mac: Option<String>,
    pub(crate) last_seen: BootMs,
}

/// An address a client claimed in REBINDING or INIT-REBOOT while listening only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ClaimRecord {
    pub(crate) pool: String,
    pub(crate) ip: Ipv4Addr,
    pub(crate) client: String,
    pub(crate) kind: String,
    pub(crate) last_seen: BootMs,
}

/// One listen-only "what WrenDNS would have done" record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WouldHaveDone {
    pub(crate) pool: String,
    pub(crate) client: String,
    pub(crate) ip: Option<Ipv4Addr>,
    pub(crate) action: String,
    pub(crate) reason: String,
    pub(crate) at: BootMs,
}

/// A router network with DHCP enabled whose range overlaps a configured WrenDNS pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RouterOverlap {
    pub(crate) pool: String,
    pub(crate) router: String,
    pub(crate) network: String,
    pub(crate) range_start: Ipv4Addr,
    pub(crate) range_end: Ipv4Addr,
}

/// Snapshot of observations published for the read API (S2-G) and guarded switch-on (S3-H).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ObservationSnapshot {
    pub(crate) servers_seen: Vec<ServerSeenRecord>,
    pub(crate) conflicts: Vec<ConflictRecord>,
    pub(crate) claims: Vec<ClaimRecord>,
    pub(crate) would_have_done: Vec<WouldHaveDone>,
    pub(crate) router_overlaps: Vec<RouterOverlap>,
    pub(crate) bind_error: Option<String>,
    pub(crate) unifi_unreadable: bool,
}

/// Mutable observation tables held on the DHCP thread.
#[derive(Debug, Default)]
pub(crate) struct ObserveState {
    servers: BTreeMap<(String, Ipv4Addr), ServerSeenRecord>,
    conflicts: BTreeMap<(String, Ipv4Addr, String), ConflictRecord>,
    claims: BTreeMap<(String, Ipv4Addr), ClaimRecord>,
    would_have: VecDeque<WouldHaveDone>,
    router_overlaps: Vec<RouterOverlap>,
    asked_unanswered: BTreeMap<String, u32>,
    bind_error: Option<String>,
    unifi_unreadable: bool,
}

impl ObserveState {
    /// Records or updates a foreign server observation without allocating on an existing entry.
    ///
    /// Returns `true` if the sighting is new or followed a `>= 60 s` gap (so the caller should
    /// persist one audit row in `observations` rather than one per flooded packet).
    pub(crate) fn note_server(&mut self, pool: &str, server: Ipv4Addr, now: BootMs) -> bool {
        if let Some((_, existing)) = self
            .servers
            .iter_mut()
            .find(|((p, s), _)| p == pool && *s == server)
        {
            let emit = now.since(existing.last_seen) >= OBS_COOLDOWN_MS;
            existing.last_seen = now;
            existing.count = existing.count.saturating_add(1);
            return emit;
        }
        if self.servers.len() < MAX_SERVERS {
            let pool_owned = pool.to_owned();
            self.servers.insert(
                (pool_owned.clone(), server),
                ServerSeenRecord {
                    pool: pool_owned,
                    server,
                    last_seen: now,
                    count: 1,
                },
            );
            return true;
        }
        false
    }

    /// Records or updates a foreign server observation.
    pub(crate) fn insert_server(&mut self, rec: ServerSeenRecord) -> bool {
        let key = (rec.pool.clone(), rec.server);
        if let Some(existing) = self.servers.get_mut(&key) {
            let emit = rec.last_seen.since(existing.last_seen) >= OBS_COOLDOWN_MS;
            existing.last_seen = rec.last_seen;
            existing.count = existing.count.saturating_add(rec.count.max(1));
            return emit;
        }
        if self.servers.len() < MAX_SERVERS {
            self.servers.insert(key, rec);
            return true;
        }
        false
    }

    /// Records or updates a conflict observation.
    ///
    /// Returns `true` when newly inserted or after a `>= 60 s` gap since the previous sighting.
    pub(crate) fn insert_conflict(&mut self, rec: ConflictRecord) -> bool {
        let key = (rec.pool.clone(), rec.ip, rec.source.clone());
        if let Some(existing) = self.conflicts.get_mut(&key) {
            let emit = rec.last_seen.since(existing.last_seen) >= OBS_COOLDOWN_MS;
            existing.last_seen = rec.last_seen;
            if rec.mac.is_some() {
                existing.mac = rec.mac;
            }
            return emit;
        }
        if self.conflicts.len() < MAX_CONFLICTS {
            self.conflicts.insert(key, rec);
            return true;
        }
        false
    }

    /// Records or updates a REBINDING / INIT-REBOOT claim.
    ///
    /// Returns `true` when newly inserted or after a `>= 60 s` gap since the previous sighting.
    pub(crate) fn insert_claim(&mut self, rec: ClaimRecord) -> bool {
        let key = (rec.pool.clone(), rec.ip);
        if let Some(existing) = self.claims.get_mut(&key) {
            let emit = rec.last_seen.since(existing.last_seen) >= OBS_COOLDOWN_MS;
            *existing = rec;
            return emit;
        }
        if self.claims.len() < MAX_CLAIMS {
            self.claims.insert(key, rec);
            return true;
        }
        false
    }

    /// Appends a "what WrenDNS would have done" entry (capped ring).
    pub(crate) fn push_would_have_done(&mut self, rec: WouldHaveDone) {
        if self.would_have.len() >= MAX_WOULD_HAVE {
            let _ = self.would_have.pop_front();
        }
        self.would_have.push_back(rec);
    }

    /// Replaces the most recent `WouldHaveDone` entry if it shares the same `(pool, client, at)`,
    /// otherwise pushes `rec` (lets stage 3's exact rule evaluation refine passive observation).
    pub(crate) fn refine_would_have_done(&mut self, rec: WouldHaveDone) {
        if let Some(last) = self.would_have.back_mut()
            && last.pool == rec.pool
            && last.client == rec.client
            && last.at == rec.at
        {
            *last = rec;
            return;
        }
        self.push_would_have_done(rec);
    }

    /// Whether any foreign client claims (REBINDING/INIT-REBOOT) were observed on `pool`.
    pub(crate) fn has_claims_for(&self, pool: &str) -> bool {
        self.claims.values().any(|c| c.pool == pool)
    }

    /// Replaces the observed router DHCP-on overlaps.
    pub(crate) fn set_router_overlaps(&mut self, overlaps: Vec<RouterOverlap>) {
        self.router_overlaps = overlaps;
    }

    /// Records whether any configured UniFi gateway could not be read.
    pub(crate) fn set_unifi_unreadable(&mut self, unreadable: bool) {
        self.unifi_unreadable = unreadable;
    }

    /// Records or clears the socket bind error.
    pub(crate) fn set_bind_error(&mut self, err: Option<String>) {
        self.bind_error = err;
    }

    /// Increments the unanswered counter for `pool`.
    pub(crate) fn bump_unanswered(&mut self, pool: &str) {
        if let Some(c) = self.asked_unanswered.get_mut(pool) {
            *c = c.saturating_add(1);
        } else {
            self.asked_unanswered.insert(pool.to_owned(), 1);
        }
    }

    /// Unanswered request count for `pool`.
    pub(crate) fn unanswered_for(&self, pool: &str) -> u32 {
        self.asked_unanswered.get(pool).copied().unwrap_or(0)
    }

    /// Foreign servers observed on `pool`, formatted for [`wrendns_dhcp::status::PoolStatus`].
    pub(crate) fn servers_for(&self, pool: &str) -> Vec<ServerSeen> {
        self.servers
            .values()
            .filter(|s| s.pool == pool || s.pool == "*")
            .map(|s| ServerSeen {
                addr: s.server,
                last_seen: s.last_seen,
            })
            .collect()
    }

    /// Distinct conflict observations for `pool`.
    pub(crate) fn conflicts_for(&self, pool: &str) -> u32 {
        let count = self.conflicts.values().filter(|c| c.pool == pool).count();
        u32::try_from(count).unwrap_or(u32::MAX)
    }

    /// Whether `pool` overlaps a router network with DHCP enabled.
    pub(crate) fn has_router_overlap(&self, pool: &str) -> bool {
        self.router_overlaps.iter().any(|o| o.pool == pool)
    }

    /// Whether a configured UniFi gateway is currently unreadable.
    pub(crate) const fn unifi_unreadable(&self) -> bool {
        self.unifi_unreadable
    }

    /// The current socket bind error, if any.
    pub(crate) fn bind_error(&self) -> Option<&str> {
        self.bind_error.as_deref()
    }

    /// Builds an immutable snapshot for the API.
    pub(crate) fn snapshot(&self) -> ObservationSnapshot {
        ObservationSnapshot {
            servers_seen: self.servers.values().cloned().collect(),
            conflicts: self.conflicts.values().cloned().collect(),
            claims: self.claims.values().cloned().collect(),
            would_have_done: self.would_have.iter().cloned().collect(),
            router_overlaps: self.router_overlaps.clone(),
            bind_error: self.bind_error.clone(),
            unifi_unreadable: self.unifi_unreadable,
        }
    }
}

/// Converts `[dhcp]` configuration into pure [`PoolDef`] definitions.
pub(crate) fn pool_defs(cfg: &DhcpConfig) -> Vec<PoolDef> {
    let mut defs = Vec::with_capacity(cfg.pool.len());
    for p in &cfg.pool {
        let Some((network, prefix)) = p.net() else {
            continue;
        };
        let mut exclusions = Vec::new();
        for ex in &p.exclusions {
            if let Some(range) = parse_exclusion(ex.as_str()) {
                exclusions.push(range);
            }
        }
        let mut reservations = BTreeMap::new();
        for r in &cfg.reservation {
            if let Some(mac) = crate::discovery::sources::parse_mac(r.mac.as_str()) {
                let def_tmp = PoolDef {
                    name: String::new(),
                    network,
                    prefix,
                    range_start: p.range_start,
                    range_end: p.range_end,
                    exclusions: Vec::new(),
                    reservations: BTreeMap::new(),
                    relay_agents: Vec::new(),
                    lease_ms: 0,
                    mclt_ms: 0,
                    t1_ms: None,
                    t2_ms: None,
                };
                if def_tmp.in_network(r.ip) {
                    reservations.insert(ClientKey::Mac(mac), r.ip);
                }
            }
        }
        let mclt_ms = {
            let cfg_ms = i64::from(p.mclt_secs).saturating_mul(1000);
            #[cfg(feature = "e2e")]
            {
                super::e2e_fixture::mclt_override_ms().unwrap_or(cfg_ms)
            }
            #[cfg(not(feature = "e2e"))]
            {
                cfg_ms
            }
        };
        defs.push(PoolDef {
            name: p.name.as_str().to_owned(),
            network,
            prefix,
            range_start: p.range_start,
            range_end: p.range_end,
            exclusions,
            reservations,
            relay_agents: p.parsed_relay_agents(),
            lease_ms: i64::from(p.lease_time_secs).saturating_mul(1000),
            mclt_ms,
            t1_ms: p.t1_secs.map(|s| i64::from(s).saturating_mul(1000)),
            t2_ms: p.t2_secs.map(|s| i64::from(s).saturating_mul(1000)),
        });
    }
    defs
}

fn parse_exclusion(s: &str) -> Option<(Ipv4Addr, Ipv4Addr)> {
    if let Some((a, b)) = s.trim().split_once('-') {
        let lo: Ipv4Addr = a.trim().parse().ok()?;
        let hi: Ipv4Addr = b.trim().parse().ok()?;
        return (u32::from(lo) <= u32::from(hi)).then_some((lo, hi));
    }
    let single: Ipv4Addr = s.trim().parse().ok()?;
    Some((single, single))
}

/// Counts usable dynamic addresses in a pool (range minus exclusions).
pub(crate) fn pool_total_addresses(pool: &PoolDef) -> u32 {
    let lo = u32::from(pool.range_start);
    let hi = u32::from(pool.range_end);
    if lo > hi {
        return 0;
    }
    let span = hi.saturating_sub(lo).saturating_add(1);
    if pool.exclusions.is_empty() {
        return span;
    }
    let mut count = 0u32;
    let mut cur = lo;
    loop {
        if pool.in_dynamic_range(Ipv4Addr::from(cur)) {
            count = count.saturating_add(1);
        }
        if cur == hi {
            break;
        }
        cur = cur.saturating_add(1);
    }
    count
}

fn find_pool_for_addr(pools: &[PoolDef], addr: Ipv4Addr) -> Option<&PoolDef> {
    if addr.is_unspecified() {
        return None;
    }
    pools.iter().find(|p| p.in_network(addr))
}

fn fallback_pool_name(pools: &[PoolDef]) -> &str {
    pools
        .iter()
        .find(|p| !p.is_relayed())
        .or_else(|| pools.first())
        .map_or("*", |p| p.name.as_str())
}

/// REQ: OPS-008 (T51.8) - resolves a listen-only packet's pool name: relayed packets (`giaddr`
/// set) match only relayed pools whose `relay_agents` covers `giaddr` (returning `None` for
/// unconfigured relays so unrelated relayed traffic never pollutes direct pools).
fn observe_pool_name<'a>(
    pkt: &Packet,
    pools: &'a [PoolDef],
    preferred_addrs: &[Ipv4Addr],
) -> Option<&'a str> {
    if !pkt.giaddr.is_unspecified() {
        return pools
            .iter()
            .find(|p| p.matches_relay(pkt.giaddr))
            .map(|p| p.name.as_str());
    }
    for &addr in preferred_addrs {
        if let Some(p) = find_pool_for_addr(pools, addr) {
            return Some(p.name.as_str());
        }
    }
    Some(fallback_pool_name(pools))
}

fn detail_for(privacy_level: u8, detail: impl FnOnce() -> String) -> String {
    if privacy_level >= 2 {
        String::new()
    } else {
        detail()
    }
}

/// Observes one parsed DHCPv4 packet in listen-only mode (no reply sent, no lease row modified).
///
/// REQ: OPS-905 - detects foreign servers in SELECTING, records REBINDING/INIT-REBOOT claims,
/// records DECLINE as a conflict observation, and records what WrenDNS would have done.
#[cfg(test)]
pub(crate) fn observe_packet(
    pkt: &Packet,
    own_ips: &[Ipv4Addr],
    pools: &[PoolDef],
    state: &mut ObserveState,
    now: BootMs,
    privacy_level: u8,
) -> Vec<StoreObservation> {
    observe_packet_with_preview(pkt, own_ips, pools, state, now, privacy_level, true)
}

/// Observes one parsed DHCPv4 packet in listen-only mode (no reply sent, no lease row modified),
/// with `record_preview` allowing the caller to throttle the 256-entry "what WrenDNS would have
/// done" ring under a packet flood while keeping every server/conflict/claim and unanswered
/// counter accurate.
#[allow(clippy::too_many_lines)]
pub(crate) fn observe_packet_with_preview(
    pkt: &Packet,
    own_ips: &[Ipv4Addr],
    pools: &[PoolDef],
    state: &mut ObserveState,
    now: BootMs,
    privacy_level: u8,
    record_preview: bool,
) -> Vec<StoreObservation> {
    let mut out = Vec::new();
    // REQ: ADR-907 (T51.3 stage 3) — skip our own active Check now probe MAC.
    if pkt.hlen >= 6 {
        let [b0, b1, b2, b3, b4, b5, ..] = pkt.chaddr;
        if super::probe::is_probe_mac([b0, b1, b2, b3, b4, b5]) {
            return out;
        }
    }

    match pkt.msg_type {
        MessageType::Request => {
            if let Some(sid) = pkt.server_id {
                // SELECTING: server identifier names the server the client chose (RFC 2131).
                let target_ip = pkt.requested.unwrap_or(sid);
                let Some(pool_name) = observe_pool_name(pkt, pools, &[target_ip, sid]) else {
                    return out;
                };
                let is_own = own_ips.contains(&sid);
                if !sid.is_unspecified() && !is_own && state.note_server(pool_name, sid, now) {
                    out.push(StoreObservation {
                        at: now,
                        kind: "other_server".to_owned(),
                        detail: detail_for(privacy_level, || {
                            format!("pool={pool_name} server={sid}")
                        }),
                    });
                }
                if record_preview {
                    state.push_would_have_done(WouldHaveDone {
                        pool: pool_name.to_owned(),
                        client: pkt.mac_text(),
                        ip: pkt.requested,
                        action: "silent".to_owned(),
                        reason: if is_own {
                            "listen-only".to_owned()
                        } else {
                            format!("other-server:{sid}")
                        },
                        at: now,
                    });
                }
            } else if !pkt.ciaddr.is_unspecified() {
                // REBINDING (or RENEWING broadcast): client claims `ciaddr`.
                let Some(pool_name) = observe_pool_name(pkt, pools, &[pkt.ciaddr]) else {
                    return out;
                };
                let client_mac = pkt.mac_text();
                let emit = state.insert_claim(ClaimRecord {
                    pool: pool_name.to_owned(),
                    ip: pkt.ciaddr,
                    client: client_mac.clone(),
                    kind: "rebinding".to_owned(),
                    last_seen: now,
                });
                state.bump_unanswered(pool_name);
                if record_preview {
                    state.push_would_have_done(WouldHaveDone {
                        pool: pool_name.to_owned(),
                        client: client_mac.clone(),
                        ip: Some(pkt.ciaddr),
                        action: "would-renew".to_owned(),
                        reason: "listen-only".to_owned(),
                        at: now,
                    });
                }
                if emit {
                    out.push(StoreObservation {
                        at: now,
                        kind: "claim_rebinding".to_owned(),
                        detail: detail_for(privacy_level, || {
                            format!("pool={pool_name} ip={} client={client_mac}", pkt.ciaddr)
                        }),
                    });
                }
            } else if let Some(req_ip) = pkt.requested {
                // INIT-REBOOT: client asks to confirm `requested` with no server_id.
                let Some(pool_name) = observe_pool_name(pkt, pools, &[req_ip]) else {
                    return out;
                };
                let client_mac = pkt.mac_text();
                let emit = state.insert_claim(ClaimRecord {
                    pool: pool_name.to_owned(),
                    ip: req_ip,
                    client: client_mac.clone(),
                    kind: "init-reboot".to_owned(),
                    last_seen: now,
                });
                if record_preview {
                    state.push_would_have_done(WouldHaveDone {
                        pool: pool_name.to_owned(),
                        client: client_mac.clone(),
                        ip: Some(req_ip),
                        action: "silent".to_owned(),
                        reason: "init-reboot-unknown".to_owned(),
                        at: now,
                    });
                }
                if emit {
                    out.push(StoreObservation {
                        at: now,
                        kind: "claim_init_reboot".to_owned(),
                        detail: detail_for(privacy_level, || {
                            format!("pool={pool_name} ip={req_ip} client={client_mac}")
                        }),
                    });
                }
            }
        }
        MessageType::Decline => {
            if let Some(ip) = pkt.requested.filter(|a| !a.is_unspecified()) {
                let Some(pool_name) = observe_pool_name(pkt, pools, &[ip]) else {
                    return out;
                };
                let client_mac = pkt.mac_text();
                if state.insert_conflict(ConflictRecord {
                    pool: pool_name.to_owned(),
                    ip,
                    source: "decline".to_owned(),
                    mac: Some(client_mac.clone()),
                    last_seen: now,
                }) {
                    out.push(StoreObservation {
                        at: now,
                        kind: "decline".to_owned(),
                        detail: detail_for(privacy_level, || {
                            format!("pool={pool_name} ip={ip} client={client_mac}")
                        }),
                    });
                }
            }
        }
        MessageType::Discover => {
            let Some(pool_name) = observe_pool_name(
                pkt,
                pools,
                &[pkt.requested.unwrap_or(Ipv4Addr::UNSPECIFIED)],
            ) else {
                return out;
            };
            state.bump_unanswered(pool_name);
            if record_preview {
                state.push_would_have_done(WouldHaveDone {
                    pool: pool_name.to_owned(),
                    client: pkt.mac_text(),
                    ip: pkt.requested,
                    action: "would-offer".to_owned(),
                    reason: "listen-only".to_owned(),
                    at: now,
                });
            }
        }
        MessageType::Release
        | MessageType::Inform
        | MessageType::Offer
        | MessageType::Ack
        | MessageType::Nak => {}
    }

    out
}

/// Active lease holders keyed by IPv4 address (for conflict checks).
pub(crate) fn active_lease_holders(
    rows: &[LeaseRow],
    now: BootMs,
) -> BTreeMap<Ipv4Addr, ClientKey> {
    let mut map = BTreeMap::new();
    for r in rows {
        if r.is_active(now)
            && let Some(c) = &r.client
        {
            map.insert(r.addr, c.clone());
        }
    }
    map
}

/// Observes conflicts from the kernel neighbour table using the same filters as discovery sources
/// (IPv4 only, REACHABLE/STALE/DELAY/PROBE, non-zero MAC, known non-container/overlay interface).
///
/// REQ: OPS-905 - records conflicts as observations only in stage 2 (no lease row mutated).
pub(crate) fn observe_neighbors(
    neigh: &[Neighbor],
    ifnames: &HashMap<u32, String>,
    pools: &[PoolDef],
    active: &BTreeMap<Ipv4Addr, ClientKey>,
    state: &mut ObserveState,
    now: BootMs,
    privacy_level: u8,
) -> Vec<StoreObservation> {
    const USABLE: [u16; 4] = [0x02, 0x04, 0x08, 0x10];
    let mut out = Vec::new();
    for n in neigh {
        if !USABLE.contains(&n.state) || n.mac == [0; 6] || super::probe::is_probe_mac(n.mac) {
            continue;
        }
        let IpAddr::V4(ip) = n.ip else {
            continue;
        };
        let Some(ifname) = ifnames.get(&n.ifindex) else {
            continue;
        };
        if crate::discovery::sources::is_container_or_overlay(ifname) {
            continue;
        }
        let Some(pool) = pools.iter().find(|p| p.in_dynamic_range(ip)) else {
            continue;
        };
        let key = ClientKey::Mac(n.mac);
        let held_by_same = active.get(&ip).is_some_and(|holder| holder == &key);
        let reserved_by_same = pool.reserved_for(ip).is_some_and(|holder| holder == &key);
        if held_by_same || reserved_by_same {
            continue;
        }
        let [m0, m1, m2, m3, m4, m5] = n.mac;
        let mac_str = format!("{m0:02x}:{m1:02x}:{m2:02x}:{m3:02x}:{m4:02x}:{m5:02x}");
        if state.insert_conflict(ConflictRecord {
            pool: pool.name.clone(),
            ip,
            source: "neighbour".to_owned(),
            mac: Some(mac_str.clone()),
            last_seen: now,
        }) {
            out.push(StoreObservation {
                at: now,
                kind: "conflict_neighbour".to_owned(),
                detail: detail_for(privacy_level, || {
                    format!("pool={} ip={ip} mac={mac_str}", pool.name)
                }),
            });
        }
    }
    out
}

/// Observes conflicts from the last hour's DNS client addresses.
///
/// REQ: OPS-905, ADR-102 - strictly read ONLY at privacy levels 0 and 1. At level 2 and above
/// `fetch_clients` is never called and nothing is recorded.
pub(crate) fn observe_dns_clients(
    privacy_level: u8,
    fetch_clients: &dyn Fn() -> Vec<([u8; 16], u64)>,
    pools: &[PoolDef],
    active: &BTreeMap<Ipv4Addr, ClientKey>,
    state: &mut ObserveState,
    now: BootMs,
) -> Vec<StoreObservation> {
    if privacy_level >= 2 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (raw_ip, _count) in fetch_clients() {
        let IpAddr::V4(ip) = Ipv6Addr::from(raw_ip).to_canonical() else {
            continue;
        };
        let Some(pool) = pools.iter().find(|p| p.in_dynamic_range(ip)) else {
            continue;
        };
        if active.contains_key(&ip) || pool.reserved_for(ip).is_some() {
            continue;
        }
        if state.insert_conflict(ConflictRecord {
            pool: pool.name.clone(),
            ip,
            source: "dns_client".to_owned(),
            mac: None,
            last_seen: now,
        }) {
            out.push(StoreObservation {
                at: now,
                kind: "conflict_dns".to_owned(),
                detail: format!("pool={} ip={ip}", pool.name),
            });
        }
    }
    out
}

/// Observes configured pools whose range overlaps a router network that has DHCP enabled.
///
/// REQ: OPS-905 - observation only in stage 2; stage 3 (S3-H) turns overlap into a switch-on refusal.
pub(crate) fn observe_router_overlaps(
    pools: &[PoolDef],
    networks: &[crate::routers::Network],
) -> Vec<RouterOverlap> {
    let mut overlaps = Vec::new();
    for p in pools {
        let p_lo = u32::from(p.range_start);
        let p_hi = u32::from(p.range_end);
        for net in networks {
            let (Some(r_start), Some(r_stop)) = (net.dhcp_start, net.dhcp_stop) else {
                continue;
            };
            let r_lo = u32::from(r_start);
            let r_hi = u32::from(r_stop);
            if p_lo <= r_hi && r_lo <= p_hi {
                overlaps.push(RouterOverlap {
                    pool: p.name.clone(),
                    router: net.router.clone(),
                    network: net.name.clone(),
                    range_start: r_start,
                    range_end: r_stop,
                });
            }
        }
    }
    overlaps
}
