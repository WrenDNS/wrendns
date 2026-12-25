// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-008, OPS-905, CLU-903 (T51.3 stage 3, ADR-1132) - DHCPv4 serving dispatch, reply
//! source selection, listen-only "would-have-done" evaluation, and thread-side guard re-check.
//!
//! Pure-ish dispatch layer between the UDP socket / SQLite writer and the pure rules in
//! `wrendns_dhcp::rules::{lease, guard, pick}`. Every wire reply built here pairs option 54 with
//! the node's own non-VIP address (`select_server_ip`) and passes that exact address to
//! `IP_PKTINFO` (`ipi_spec_dst`).

use std::net::Ipv4Addr;

use wrendns_config::{
    DhcpBootClient, DhcpBootEntry, DhcpConfig, DhcpPoolConfig, DhcpSubOption, DhcpVendorEntry,
};
use wrendns_dhcp::rules::guard::{
    GatewayReadStatus, PoolRange, RouterDhcpRange, SwitchOnInput, SwitchOnOutcome, SwitchOnRefusal,
    UnreadablePolicy, switch_on_check,
};
use wrendns_dhcp::rules::lease::{
    ClientRequest, ClusterLeaseContext, LeaseBook, LeaseDecision, LeaseEffect, RequestKind,
    handle_cluster_request, handle_request,
};
use wrendns_dhcp::rules::node::NodeState;
use wrendns_dhcp::rules::pick::PoolDef;
use wrendns_dhcp::status::HeldBack;
use wrendns_dhcp::types::{BootMs, DurMs, LeaseRow};
use wrendns_dhcp::wire::{
    BootClient, BootReply, MessageType, Packet, Reply, ReplyConfig, SubValue, VendorReply,
    build_reply, destination, encode_sub_options,
};
use wrendns_net::Ipv4Interface;

use super::observe::{ObserveState, WouldHaveDone};
use super::writer::{QueuedReply, WriteGate};

/// Result of dispatching one incoming packet while serving.
#[derive(Debug, Default)]
pub(crate) struct ServeOutcome {
    /// Wire reply with NO store persistence effects (e.g., `OFFER`, `INFORM-ACK`, stateless `NAK`)
    /// that can be transmitted immediately.
    pub(crate) immediate_reply: Option<QueuedReply>,
    /// Wire reply paired with store persistence effects (`ACK` or conflict `NAK`) that MUST wait
    /// for `PendingCommit::flush` to succeed before sending.
    pub(crate) queued_reply: Option<QueuedReply>,
    /// Persistence effects to enqueue in [`super::writer::PendingCommit`].
    pub(crate) effects: Vec<LeaseEffect>,
    /// True when this packet was renewed during a safety wait (`Wl`).
    pub(crate) renewed_in_wait: bool,
    /// True when a client asked for an address (`DISCOVER` / `REQUEST`) and received no answer.
    pub(crate) unanswered: bool,
}

/// Selects the node's own non-VIP IPv4 address and interface index for `pool`.
///
/// REQ: OPS-008 (T51.3, T51.8) - option 54 and `IP_PKTINFO`'s `ipi_spec_dst` must always be this
/// node's own non-VIP address, never a keepalived VIP.
/// - For direct pools (`!pool.is_relayed()`), picks the node's primary non-`/32` address on the
///   pool's subnet (and its `ifindex`).
/// - For relayed pools (`pool.is_relayed()`), the node does not need a local interface on
///   `pool.network`: picks the node's own non-`/32` non-loopback address (preferring the incoming
///   destination's interface, then `incoming_ifindex`, then any non-container interface, then
///   `own_ips[0]`) and returns `ifindex = 0` so the kernel routes unicast replies to `(giaddr, 67)`
///   or `(ciaddr, 68)` via the routing table while pinning `ipi_spec_dst`.
pub(crate) fn select_server_ip(
    pool: &PoolDef,
    ifaces: &[Ipv4Interface],
    own_ips: &[Ipv4Addr],
    incoming_ifindex: Option<u32>,
    incoming_dst: Option<Ipv4Addr>,
) -> Option<(Ipv4Addr, u32)> {
    if pool.is_relayed() {
        let primary_on = |iface: &Ipv4Interface| -> Option<Ipv4Addr> {
            if crate::discovery::sources::is_container_or_overlay(&iface.name) {
                return None;
            }
            iface
                .addrs
                .iter()
                .find(|a| a.prefix < 32 && !a.addr.is_loopback() && !a.addr.is_unspecified())
                .map(|a| a.addr)
        };
        if let Some(dst) =
            incoming_dst.filter(|d| !d.is_unspecified() && !d.is_broadcast() && !d.is_loopback())
        {
            for iface in ifaces {
                if crate::discovery::sources::is_container_or_overlay(&iface.name) {
                    continue;
                }
                if let Some(matched) = iface.addrs.iter().find(|a| a.addr == dst) {
                    if matched.prefix < 32 {
                        return Some((dst, 0));
                    }
                    if let Some(primary) = primary_on(iface) {
                        return Some((primary, 0));
                    }
                }
            }
        }
        if let Some(idx) = incoming_ifindex.filter(|&i| i != 0)
            && let Some(iface) = ifaces.iter().find(|i| i.ifindex == idx)
            && let Some(ip) = primary_on(iface)
        {
            return Some((ip, 0));
        }
        for iface in ifaces {
            if let Some(ip) = primary_on(iface) {
                return Some((ip, 0));
            }
        }
        return own_ips
            .iter()
            .copied()
            .find(|ip| !ip.is_unspecified() && !ip.is_broadcast())
            .map(|ip| (ip, 0));
    }

    let pick_on = |iface: &Ipv4Interface| -> Option<(Ipv4Addr, u32)> {
        if crate::discovery::sources::is_container_or_overlay(&iface.name) {
            return None;
        }
        // Prefer exact pool prefix (first/primary address), then any non-/32 address in network.
        if let Some(a) = iface
            .addrs
            .iter()
            .find(|a| a.prefix == pool.prefix && pool.in_network(a.addr))
        {
            return Some((a.addr, iface.ifindex));
        }
        iface
            .addrs
            .iter()
            .find(|a| a.prefix < 32 && pool.in_network(a.addr))
            .map(|a| (a.addr, iface.ifindex))
    };

    if let Some(idx) = incoming_ifindex.filter(|&i| i != 0)
        && let Some(iface) = ifaces.iter().find(|i| i.ifindex == idx)
        && let Some(found) = pick_on(iface)
    {
        return Some(found);
    }

    for iface in ifaces {
        if let Some(found) = pick_on(iface) {
            return Some(found);
        }
    }

    // Fallback for synthetic/loopback test feeds where the pool subnet is not on a physical NIC.
    own_ips
        .iter()
        .copied()
        .find(|ip| pool.in_network(*ip))
        .map(|ip| (ip, incoming_ifindex.unwrap_or(0)))
}

/// Chooses the pool matching `pkt` (returns index into `pools` / `cfg.pool` and reference).
///
/// REQ: OPS-008 (T51.3, T51.8):
/// - Relayed packets (`!pkt.giaddr.is_unspecified()`) match ONLY relayed pools whose
///   `relay_agents` covers `pkt.giaddr` (never direct pools or single-pool fallback).
/// - Unicast packets with `giaddr == 0` and non-zero `ciaddr` (RFC 2131 RENEWING / RELEASE /
///   INFORM sent directly to option 54 by a bound client) match any pool (direct or relayed)
///   containing `ciaddr`.
/// - All other packets (direct LAN broadcast / initial discovery) match ONLY direct pools
///   (`!p.is_relayed()`).
pub(crate) fn select_pool<'a>(
    pkt: &Packet,
    pools: &'a [PoolDef],
    incoming_dst: Option<Ipv4Addr>,
    ifaces: &[Ipv4Interface],
    incoming_ifindex: Option<u32>,
) -> Option<(usize, &'a PoolDef)> {
    // 1. Relayed packet: match exclusively by `giaddr` against configured relayed pools.
    if !pkt.giaddr.is_unspecified() {
        return pools
            .iter()
            .enumerate()
            .find(|(_, p)| p.matches_relay(pkt.giaddr));
    }

    // 2. Direct unicast from a bound client (RENEWING / RELEASE / INFORM): may belong to a
    //    relayed pool because RFC 2131 sends T1 renewals unicast straight to option 54.
    let is_unicast = incoming_dst.is_some_and(|d| !d.is_unspecified() && !d.is_broadcast());
    if is_unicast
        && !pkt.ciaddr.is_unspecified()
        && let Some(found) = pools
            .iter()
            .enumerate()
            .find(|(_, p)| p.in_network(pkt.ciaddr))
    {
        return Some(found);
    }

    // 3. Direct LAN packet: match only direct (non-relayed) pools.
    let by_direct_addr = |addr: Ipv4Addr| -> Option<(usize, &'a PoolDef)> {
        if addr.is_unspecified() || addr.is_broadcast() {
            return None;
        }
        pools
            .iter()
            .enumerate()
            .find(|(_, p)| !p.is_relayed() && p.in_network(addr))
    };

    if let Some(found) = by_direct_addr(pkt.ciaddr) {
        return Some(found);
    }
    if let Some(req) = pkt.requested
        && let Some(found) = by_direct_addr(req)
    {
        return Some(found);
    }
    if let Some(sid) = pkt.server_id
        && let Some(found) = by_direct_addr(sid)
    {
        return Some(found);
    }
    if let Some(dst) = incoming_dst
        && let Some(found) = by_direct_addr(dst)
    {
        return Some(found);
    }
    if let Some(idx) = incoming_ifindex.filter(|&i| i != 0)
        && let Some(iface) = ifaces.iter().find(|i| i.ifindex == idx)
    {
        for a in &iface.addrs {
            if let Some(found) = by_direct_addr(a.addr) {
                return Some(found);
            }
        }
    }
    let mut direct = pools.iter().enumerate().filter(|(_, p)| !p.is_relayed());
    if let Some(only) = direct.next()
        && direct.next().is_none()
    {
        return Some(only);
    }
    None
}

/// REQ: OPS-906 (T52.2, ADR-1210) - what the pool tells the boot client that sent `pkt`; `None` for
/// a device that does not say it is one, or whose type has no entry.
fn boot_for(entries: &[DhcpBootEntry], pkt: &Packet) -> Option<BootReply> {
    if entries.is_empty() {
        return None;
    }
    let client = match pkt.boot_client()? {
        BootClient::Bios => DhcpBootClient::Bios,
        BootClient::UefiX86 => DhcpBootClient::UefiX86,
        BootClient::UefiX64 => DhcpBootClient::UefiX64,
        BootClient::UefiArm64 => DhcpBootClient::UefiArm64,
        BootClient::HttpX64 => DhcpBootClient::HttpX64,
        BootClient::HttpArm64 => DhcpBootClient::HttpArm64,
        BootClient::Ipxe => DhcpBootClient::Ipxe,
    };
    let e = entries.iter().find(|e| e.client == client)?;
    if let Some(url) = &e.url {
        return Some(BootReply::Url {
            url: url.as_str().to_owned(),
            http_client: client != DhcpBootClient::Ipxe,
        });
    }
    Some(BootReply::File {
        server: e.server?,
        file: e.file.as_ref()?.as_str().to_owned(),
    })
}

/// The typed value of one sub-option; `None` when it has none (the configuration check refuses it).
fn sub_value(o: &DhcpSubOption) -> Option<(u8, SubValue)> {
    let value = if !o.ipv4.is_empty() {
        SubValue::Ipv4(o.ipv4.clone())
    } else if let Some(t) = &o.text {
        SubValue::Text(t.as_str().to_owned())
    } else if let Some(n) = o.u8_value {
        SubValue::U8(n)
    } else if let Some(n) = o.u16_value {
        SubValue::U16(n)
    } else {
        SubValue::U32(o.u32_value?)
    };
    Some((o.code, value))
}

/// REQ: OPS-907 (T52.3, ADR-1210) - what the pool tells the vendor class of `pkt`'s sender: the
/// entry with the longest class that its option 60 starts with. `None` for a device without a
/// match, and for a boot client, which has its own list.
fn vendor_for(entries: &[DhcpVendorEntry], pkt: &Packet) -> Option<VendorReply> {
    let class = &pkt.vendor_class;
    if entries.is_empty() || class.is_empty() || pkt.boot_client().is_some() {
        return None;
    }
    let e = entries
        .iter()
        .filter(|e| !e.class.is_empty() && class.starts_with(e.class.as_str().as_bytes()))
        .max_by_key(|e| e.class.len())?;
    let subs: Vec<(u8, SubValue)> = match e.controller {
        Some(a) => vec![(1, SubValue::Ipv4(vec![a]))],
        None => e.sub_options.iter().filter_map(sub_value).collect(),
    };
    Some(VendorReply {
        sub_options: encode_sub_options(&subs)?,
        tftp_name: e.tftp_name.as_ref().map(|n| n.as_str().to_owned()),
        tftp_servers: e.tftp_servers.clone(),
    })
}

/// Builds the wire [`ReplyConfig`] for `pool_cfg` and `server_ip`, as the client of `pkt` gets it.
pub(crate) fn reply_config_for(
    pkt: &Packet,
    pool_cfg: &DhcpPoolConfig,
    pool_def: &PoolDef,
    server_ip: Ipv4Addr,
    (lease_secs, t1_secs, t2_secs): (u32, u32, u32),
) -> ReplyConfig {
    let mask = if (1..=32).contains(&pool_def.prefix) {
        Ipv4Addr::from(u32::MAX << (32 - u32::from(pool_def.prefix)))
    } else {
        Ipv4Addr::new(255, 255, 255, 0)
    };
    ReplyConfig {
        server_ip,
        mask,
        router: pool_cfg.router,
        dns: pool_cfg.dns.clone(),
        ntp: pool_cfg.ntp.clone(),
        domain: pool_cfg.domain.as_ref().map(|d| d.as_str().to_owned()),
        search: pool_cfg
            .search
            .iter()
            .map(|s| s.as_str().to_owned())
            .collect(),
        lease_secs,
        boot: boot_for(&pool_cfg.boot, pkt),
        vendor: vendor_for(&pool_cfg.vendor, pkt),
        t1_secs,
        t2_secs,
    }
}

/// Normalizes a parsed wire [`Packet`] into a pure [`ClientRequest`].
///
/// Skips our own active Check now probe MAC (ADR-907) and strips host names at privacy level 2+
/// (AC9).
pub(crate) fn packet_to_client_request(
    pkt: &Packet,
    incoming_dst: Option<Ipv4Addr>,
    privacy_level: u8,
) -> Option<ClientRequest> {
    if pkt.hlen >= 6 {
        let [b0, b1, b2, b3, b4, b5, ..] = pkt.chaddr;
        if super::probe::is_probe_mac([b0, b1, b2, b3, b4, b5]) {
            return None;
        }
    }
    let client = pkt.client_key();
    let hostname = if privacy_level >= 2 {
        None
    } else {
        pkt.hostname.clone()
    };
    match pkt.msg_type {
        MessageType::Discover => Some(ClientRequest::Discover {
            client,
            requested: pkt.requested,
            hostname,
        }),
        MessageType::Request => {
            let kind = if pkt.server_id.is_some() {
                RequestKind::Selecting
            } else if pkt.ciaddr.is_unspecified() {
                RequestKind::InitReboot
            } else if incoming_dst.is_some_and(|ip| ip.is_broadcast()) {
                RequestKind::Rebinding
            } else {
                RequestKind::Renewing
            };
            Some(ClientRequest::Request {
                client,
                kind,
                ciaddr: (!pkt.ciaddr.is_unspecified()).then_some(pkt.ciaddr),
                requested: pkt.requested,
                server_id: pkt.server_id,
                hostname,
            })
        }
        MessageType::Release => (!pkt.ciaddr.is_unspecified()).then_some(ClientRequest::Release {
            client,
            ciaddr: pkt.ciaddr,
        }),
        MessageType::Decline => pkt
            .requested
            .filter(|a| !a.is_unspecified())
            .or_else(|| (!pkt.ciaddr.is_unspecified()).then_some(pkt.ciaddr))
            .map(|addr| ClientRequest::Decline { client, addr }),
        MessageType::Inform => (!pkt.ciaddr.is_unspecified()).then_some(ClientRequest::Inform {
            client,
            ciaddr: pkt.ciaddr,
        }),
        MessageType::Offer | MessageType::Ack | MessageType::Nak => None,
    }
}

/// Evaluates `pkt` against a read-only clone of `node` and `book` so listen-only mode records
/// accurately what WrenDNS *would* have answered without mutating state or sending anything.
///
/// REQ: OPS-905 (T51.3 stage 3).
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_listen_only(
    node: &NodeState,
    book: &LeaseBook,
    pool: &PoolDef,
    server_ip: Ipv4Addr,
    pkt: &Packet,
    incoming_dst: Option<Ipv4Addr>,
    privacy_level: u8,
    now: BootMs,
) -> Option<WouldHaveDone> {
    let req = packet_to_client_request(pkt, incoming_dst, privacy_level)?;
    let mut sim_node = node.clone();
    let mut sim_book = book.clone();
    let (decision, _fx) = handle_request(&mut sim_node, &mut sim_book, pool, server_ip, req, now);
    let fallback_ip = pkt
        .requested
        .filter(|a| !a.is_unspecified())
        .or_else(|| (!pkt.ciaddr.is_unspecified()).then_some(pkt.ciaddr));
    let (action, ip, reason) = match decision {
        LeaseDecision::Offer { addr, .. } => ("would-offer", Some(addr), "listen-only".to_owned()),
        LeaseDecision::Ack {
            addr,
            renewed_in_wait,
            ..
        } => (
            if renewed_in_wait {
                "would-renew-in-wait"
            } else {
                "would-ack"
            },
            Some(addr),
            "listen-only".to_owned(),
        ),
        LeaseDecision::Nak { reason } => ("would-nak", fallback_ip, reason.to_owned()),
        LeaseDecision::InformAck => (
            "would-inform-ack",
            (!pkt.ciaddr.is_unspecified()).then_some(pkt.ciaddr),
            "listen-only".to_owned(),
        ),
        LeaseDecision::Silent { reason } => ("silent", fallback_ip, reason.to_owned()),
    };
    Some(WouldHaveDone {
        pool: pool.name.clone(),
        client: pkt.mac_text(),
        ip,
        action: action.to_owned(),
        reason,
        at: now,
    })
}

/// The reply for a decision, its `(lease, T1, T2)` in seconds, whether it was a renewal during a
/// wait, and whether the client was left without an answer.
fn decision_to_reply(
    decision: &LeaseDecision,
    is_ask: bool,
) -> (Option<Reply>, (u32, u32, u32), bool, bool) {
    match *decision {
        LeaseDecision::Offer {
            addr,
            lease_secs,
            t1_secs,
            t2_secs,
        } => (
            Some(Reply {
                msg_type: MessageType::Offer,
                yiaddr: addr,
            }),
            (lease_secs, t1_secs, t2_secs),
            false,
            false,
        ),
        LeaseDecision::Ack {
            addr,
            lease_secs,
            t1_secs,
            t2_secs,
            renewed_in_wait,
        } => (
            Some(Reply {
                msg_type: MessageType::Ack,
                yiaddr: addr,
            }),
            (lease_secs, t1_secs, t2_secs),
            renewed_in_wait,
            false,
        ),
        LeaseDecision::Nak { .. } => (
            Some(Reply {
                msg_type: MessageType::Nak,
                yiaddr: Ipv4Addr::UNSPECIFIED,
            }),
            (0, 0, 0),
            false,
            false,
        ),
        LeaseDecision::InformAck => (
            Some(Reply {
                msg_type: MessageType::Ack,
                yiaddr: Ipv4Addr::UNSPECIFIED,
            }),
            (0, 0, 0),
            false,
            false,
        ),
        LeaseDecision::Silent { reason } => (
            None,
            (0, 0, 0),
            false,
            is_ask && reason != "other-server-selected" && reason != "not-active",
        ),
    }
}

/// Processes one client packet in serving mode through the pure lease rules (`handle_cluster_request`
/// when clustered, `handle_request` when standalone), enforcing the 50 writes/s [`WriteGate`]
/// (renewals prioritized over DISCOVERs) and pairing every wire reply with `server_ip` (both
/// option 54 and `IP_PKTINFO` source).
#[allow(clippy::too_many_arguments)]
pub(crate) fn process_serving_packet<F>(
    node: &mut NodeState,
    book: &mut LeaseBook,
    gate: &mut WriteGate,
    pool: &PoolDef,
    pool_cfg: &DhcpPoolConfig,
    server_ip: Ipv4Addr,
    ifindex: u32,
    pkt: &Packet,
    incoming_dst: Option<Ipv4Addr>,
    privacy_level: u8,
    client_port: u16,
    server_port: u16,
    cluster_ctx: Option<ClusterLeaseContext>,
    back_bound_for: F,
    now: BootMs,
) -> ServeOutcome
where
    F: FnOnce(Option<&LeaseRow>) -> Option<Option<BootMs>>,
{
    let Some(req) = packet_to_client_request(pkt, incoming_dst, privacy_level) else {
        return ServeOutcome::default();
    };

    let allowed = match &req {
        ClientRequest::Discover { .. } => gate.allow_discover(now),
        ClientRequest::Request {
            kind: RequestKind::Selecting | RequestKind::InitReboot,
            ..
        } => gate.allow_new_grant(now),
        _ => true,
    };
    if !allowed {
        return ServeOutcome {
            unanswered: true,
            ..ServeOutcome::default()
        };
    }

    let is_ask = matches!(
        req,
        ClientRequest::Discover { .. } | ClientRequest::Request { .. }
    );
    let is_first_grant_req = matches!(
        req,
        ClientRequest::Discover { .. }
            | ClientRequest::Request {
                kind: RequestKind::Selecting | RequestKind::InitReboot,
                ..
            }
    );
    let (decision, effects) = match cluster_ctx {
        Some(ctx) => {
            handle_cluster_request(node, book, pool, server_ip, req, ctx, back_bound_for, now)
        }
        None => handle_request(node, book, pool, server_ip, req, now),
    };

    if effects
        .iter()
        .any(|e| matches!(e, LeaseEffect::CommitRow(_)))
    {
        gate.record_write(now);
    }

    let requires_right = is_first_grant_req
        && matches!(
            decision,
            LeaseDecision::Offer { .. } | LeaseDecision::Ack { .. }
        );
    let (reply_opt, timers, renewed_in_wait, unanswered) = decision_to_reply(&decision, is_ask);

    let built = reply_opt.map(|reply| {
        let rc = reply_config_for(pkt, pool_cfg, pool, server_ip, timers);
        let built = build_reply(&rc, pkt, &reply);
        if built.left_out {
            if rc.boot.is_some() {
                super::metrics::record_boot_left_out();
            } else {
                super::metrics::record_vendor_left_out();
            }
        }
        let payload = built.bytes;
        let dest = destination(pkt, &reply, client_port, server_port);
        QueuedReply {
            payload,
            dest,
            src_ip: server_ip,
            ifindex,
            requires_right,
        }
    });

    if effects.is_empty() {
        ServeOutcome {
            immediate_reply: built,
            queued_reply: None,
            effects,
            renewed_in_wait,
            unanswered,
        }
    } else {
        ServeOutcome {
            immediate_reply: None,
            queued_reply: built,
            effects,
            renewed_in_wait,
            unanswered,
        }
    }
}

/// Runs S2-D2's pure [`switch_on_check`] inside the DHCP thread for `pool_name` (or all pools),
/// using what the thread itself observes (listen-only start at this boot, foreign servers seen,
/// configured pools, router DHCP-on overlaps, and UniFi readability).
///
/// REQ: OPS-905 (T51.3 stage 3) - guarantees serving never activates when a blocker is present,
/// regardless of what set the serving flag.
pub(crate) fn recheck_serving_guard(
    cfg: &DhcpConfig,
    pool_name: &str,
    node_state: &NodeState,
    obs: &ObserveState,
    router_nets: &[crate::routers::Network],
    unifi_routers: &[String],
    now: BootMs,
) -> SwitchOnOutcome {
    let matching_pools: Vec<&DhcpPoolConfig> = cfg
        .pool
        .iter()
        .filter(|p| pool_name == "*" || p.name.as_str() == pool_name)
        .collect();
    let pool_ranges: Vec<PoolRange> = matching_pools
        .iter()
        .map(|p| PoolRange {
            name: p.name.as_str().to_owned(),
            start: p.range_start,
            end: p.range_end,
        })
        .collect();
    let cfg_min_ms: DurMs = matching_pools
        .iter()
        .map(|p| i64::from(p.listen_only_min_secs).saturating_mul(1000))
        .max()
        .unwrap_or(i64::from(wrendns_config::dhcp::LISTEN_ONLY_MIN_SECS) * 1000);
    let min_ms: DurMs = {
        #[cfg(feature = "e2e")]
        {
            super::e2e_fixture::listen_min_override_ms().unwrap_or(cfg_min_ms)
        }
        #[cfg(not(feature = "e2e"))]
        {
            cfg_min_ms
        }
    };

    let mut servers_seen: Vec<Ipv4Addr> = Vec::new();
    for p in &matching_pools {
        for s in obs.servers_for(p.name.as_str()) {
            if !servers_seen.contains(&s.addr) {
                servers_seen.push(s.addr);
            }
        }
    }

    let router_ranges: Vec<RouterDhcpRange> = router_nets
        .iter()
        .filter_map(|n| {
            let (start, end) = (n.dhcp_start?, n.dhcp_stop?);
            Some(RouterDhcpRange {
                router: n.router.clone(),
                network_name: n.name.clone(),
                start,
                end,
            })
        })
        .collect();

    let gateway_status = if unifi_routers.is_empty() {
        GatewayReadStatus::NoUniFiConfigured
    } else if obs.unifi_unreadable() {
        GatewayReadStatus::Unreadable {
            routers: unifi_routers.to_vec(),
        }
    } else {
        GatewayReadStatus::ReadOk
    };

    switch_on_check(&SwitchOnInput {
        listen_since: node_state.listen.since,
        now,
        minimum: min_ms,
        servers_seen: &servers_seen,
        pools: &pool_ranges,
        router_ranges: &router_ranges,
        gateway_status: &gateway_status,
        // Owner Q1 Option B (decided 2026-12-05): allow with preview warning, extra ack, audit
        // note, and DHCPUnifiUnreadable alert until the gateway reads cleanly.
        unreadable_policy: UnreadablePolicy::WarnAndAudit,
    })
}

/// Maps the first refusal from [`switch_on_check`] into a [`HeldBack`] status value.
pub(crate) fn refusal_to_held_back(reasons: &[SwitchOnRefusal]) -> HeldBack {
    for r in reasons {
        if matches!(r, SwitchOnRefusal::OtherServerSeen { .. }) {
            return HeldBack::OtherServerSeen;
        }
    }
    for r in reasons {
        if matches!(r, SwitchOnRefusal::UnifiOverlap { .. }) {
            return HeldBack::UnifiOverlap;
        }
    }
    for r in reasons {
        if matches!(r, SwitchOnRefusal::UnreadableGateway { .. }) {
            return HeldBack::Unreadable;
        }
    }
    for r in reasons {
        if let SwitchOnRefusal::MinimumListenOnlyNotElapsed { until } = r {
            return HeldBack::MinimumListenOnly { until: *until };
        }
    }
    HeldBack::ListenOnlyAtStart
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

    use wrendns_config::{DhcpConfig, DhcpPoolConfig, SafeString};
    use wrendns_dhcp::rules::lease::{LeaseBook, begin_takeover};
    use wrendns_dhcp::rules::node::{Event, step};
    use wrendns_dhcp::rules::start::{
        Beside, RecordRead, StartConfig, StartInput, StoreRead, start,
    };
    use wrendns_dhcp::types::{BootMs, ClientKey, HOUR, LeaseState, MIN, NodeRecord};
    use wrendns_dhcp::wire::{MAGIC, MessageType, Packet};
    use wrendns_net::{IfaceAddr, Ipv4Interface};
    use wrendns_store::dhcp::{DhcpPaths, DhcpStore};

    use super::*;
    use crate::dhcp::observe::{ObserveState, pool_defs};
    use crate::dhcp::socket::DhcpSocket;
    use crate::dhcp::thread::open_and_start;
    use crate::dhcp::writer::{PendingCommit, WriteGate};

    fn sample_pool_cfg() -> DhcpPoolConfig {
        DhcpPoolConfig {
            name: SafeString::new("lan").unwrap(),
            network: SafeString::new("192.0.2.0/24").unwrap(),
            range_start: Ipv4Addr::new(192, 0, 2, 100),
            range_end: Ipv4Addr::new(192, 0, 2, 120),
            router: Some(Ipv4Addr::new(192, 0, 2, 1)),
            dns: Vec::new(),
            domain: Some(SafeString::new("lan.test").unwrap()),
            search: Vec::new(),
            ntp: Vec::new(),
            lease_time_secs: 86_400,
            t1_secs: None,
            t2_secs: None,
            mclt_secs: 900,
            previous_lease_time_secs: None,
            previous_mclt_secs: None,
            exclusions: Vec::new(),
            listen_only_min_secs: 600,
            relay_agents: Vec::new(),
            boot: Vec::new(),
            vendor: Vec::new(),
        }
    }

    fn sample_dhcp_cfg() -> DhcpConfig {
        DhcpConfig {
            enabled: true,
            eligible_nodes: Vec::new(),
            pool: vec![sample_pool_cfg()],
            reservation: Vec::new(),
            v6: wrendns_config::DhcpV6Config::default(),
        }
    }

    fn fresh_node(now: BootMs) -> NodeState {
        start(StartInput {
            node: 0,
            now,
            fresh_gen: 1,
            store: StoreRead::Absent,
            record: RecordRead::Absent,
            beside: Beside {
                marker: true,
                ..Beside::default()
            },
            config: StartConfig {
                lease: 24 * HOUR,
                mclt: 15 * MIN,
                prev_lease: None,
                prev_mclt: None,
            },
        })
        .state
    }

    fn pkt(
        msg_type: MessageType,
        mac: [u8; 6],
        ciaddr: Ipv4Addr,
        requested: Option<Ipv4Addr>,
        server_id: Option<Ipv4Addr>,
    ) -> Packet {
        let mut hw = [0u8; 16];
        hw[..6].copy_from_slice(&mac);
        Packet {
            xid: 0x2233_4455,
            flags: 0,
            ciaddr,
            giaddr: Ipv4Addr::UNSPECIFIED,
            chaddr: hw,
            hlen: 6,
            htype: 1,
            msg_type,
            requested,
            server_id,
            client_id: None,
            hostname: Some("workstation-1".to_owned()),
            param_list: vec![1, 3, 6],
            max_size: None,
            vendor_class: Vec::new(),
            user_class: Vec::new(),
            arch: None,
            machine_id: None,
        }
    }

    /// Reads option 54 (Server Identifier) out of a raw BOOTREPLY buffer.
    fn extract_option_54(reply: &[u8]) -> Option<Ipv4Addr> {
        if reply.len() < 240 || reply.get(236..240) != Some(MAGIC.as_slice()) {
            return None;
        }
        let mut i = 240;
        while i < reply.len() {
            let code = reply[i];
            if code == 255 {
                break;
            }
            if code == 0 {
                i += 1;
                continue;
            }
            let len = usize::from(*reply.get(i + 1)?);
            let data = reply.get(i + 2..i + 2 + len)?;
            if code == 54 && len == 4 {
                return Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
            }
            i += 2 + len;
        }
        None
    }

    /// REQ: OPS-008 - reply source address equals option 54 (and never selects a VIP over the
    /// interface's primary address). Verified end-to-end across a real UDP `IP_PKTINFO` send.
    #[test]
    fn ops_008_reply_source_equals_option_54() {
        let cfg = sample_dhcp_cfg();
        let pools = pool_defs(&cfg);
        let pool = &pools[0];

        // 1. With a keepalived VIP on the same interface (both secondary /24 and /32),
        //    select_server_ip always chooses the interface's own primary IP, never the VIP.
        let ifaces = vec![Ipv4Interface {
            name: "eth0".to_owned(),
            ifindex: 2,
            addrs: vec![
                IfaceAddr {
                    addr: Ipv4Addr::new(192, 0, 2, 10),
                    prefix: 24,
                },
                IfaceAddr {
                    addr: Ipv4Addr::new(192, 0, 2, 250),
                    prefix: 24,
                },
                IfaceAddr {
                    addr: Ipv4Addr::new(192, 0, 2, 251),
                    prefix: 32,
                },
            ],
        }];
        assert_eq!(
            select_server_ip(pool, &ifaces, &[], Some(2), None),
            Some((Ipv4Addr::new(192, 0, 2, 10), 2))
        );

        // 2. End-to-end UDP reply via DhcpSocket::send_reply (IP_PKTINFO) over loopback:
        //    observed UDP source IP == option 54 inside the received DHCP reply.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let client_sock =
                tokio::net::UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
                    .await
                    .unwrap();
            let SocketAddr::V4(client_v4) = client_sock.local_addr().unwrap() else {
                panic!("expected v4");
            };
            let client_port = client_v4.port();
            let server_sock =
                DhcpSocket::bind_for_test(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).unwrap();
            let server_port = server_sock.local_addr().unwrap().port();

            let mut lo_pool_cfg = sample_pool_cfg();
            lo_pool_cfg.network = SafeString::new("127.0.0.0/8").unwrap();
            lo_pool_cfg.range_start = Ipv4Addr::new(127, 0, 0, 10);
            lo_pool_cfg.range_end = Ipv4Addr::new(127, 0, 0, 20);
            lo_pool_cfg.router = Some(Ipv4Addr::LOCALHOST);
            let lo_cfg = DhcpConfig {
                enabled: true,
                eligible_nodes: Vec::new(),
                pool: vec![lo_pool_cfg.clone()],
                reservation: Vec::new(),
                v6: wrendns_config::DhcpV6Config::default(),
            };
            let lo_pools = pool_defs(&lo_cfg);

            let mut node = fresh_node(BootMs::new(1_000));
            let mut book = LeaseBook::default();
            let mut gate = WriteGate::default();
            let req_pkt = pkt(
                MessageType::Inform,
                [0x02, 0, 0, 0, 0, 0x09],
                Ipv4Addr::LOCALHOST,
                None,
                None,
            );
            let out = process_serving_packet(
                &mut node,
                &mut book,
                &mut gate,
                &lo_pools[0],
                &lo_pool_cfg,
                Ipv4Addr::LOCALHOST,
                0,
                &req_pkt,
                Some(Ipv4Addr::LOCALHOST),
                0,
                client_port,
                server_port,
                None,
                |_| None,
                BootMs::new(1_000),
            );
            let q = out.immediate_reply.expect("INFORM yields immediate ACK");
            assert_eq!(q.src_ip, Ipv4Addr::LOCALHOST);
            assert_eq!(q.dest, SocketAddrV4::new(Ipv4Addr::LOCALHOST, client_port));
            server_sock
                .send_reply(&q.payload, q.dest, q.src_ip, q.ifindex)
                .await
                .unwrap();

            let mut rx = vec![0u8; 1500];
            let (n, src) = client_sock.recv_from(&mut rx).await.unwrap();
            let SocketAddr::V4(src_v4) = src else {
                panic!("expected v4");
            };
            let src_ip = *src_v4.ip();
            let opt54 = extract_option_54(&rx[..n]).expect("reply must carry option 54");
            assert_eq!(src_ip, opt54, "UDP source IP must equal DHCP option 54");
        });
    }

    /// REQ: OPS-905 - a DECLINE from the lease holder marks the address ABANDONED (client = None)
    /// and persists it to the store so the next client skips it; a forged DECLINE from a
    #[allow(clippy::too_many_arguments)]
    fn serve_at(
        node: &mut NodeState,
        book: &mut LeaseBook,
        gate: &mut WriteGate,
        pool: &PoolDef,
        pool_cfg: &DhcpPoolConfig,
        server_ip: Ipv4Addr,
        frame: &Packet,
        at: BootMs,
    ) -> ServeOutcome {
        process_serving_packet(
            node,
            book,
            gate,
            pool,
            pool_cfg,
            server_ip,
            0,
            frame,
            None,
            0,
            68,
            67,
            None,
            |_| None,
            at,
        )
    }

    fn boot_entries() -> Vec<DhcpBootEntry> {
        let file = |client, file: &str| DhcpBootEntry {
            client,
            server: Some(Ipv4Addr::new(192, 0, 2, 20)),
            file: Some(SafeString::new(file).unwrap()),
            url: None,
        };
        let url = |client, url: &str| DhcpBootEntry {
            client,
            server: None,
            file: None,
            url: Some(SafeString::new(url).unwrap()),
        };
        vec![
            file(DhcpBootClient::Bios, "bios.kpxe"),
            file(DhcpBootClient::UefiX64, "x64.efi"),
            url(DhcpBootClient::HttpX64, "http://192.0.2.20/x64.efi"),
            url(DhcpBootClient::Ipxe, "http://192.0.2.20/menu.ipxe"),
        ]
    }

    /// The OFFER and the ACK that a fresh node gives to the client of `disc`.
    fn offer_and_ack(entries: Vec<DhcpBootEntry>, disc: &Packet) -> [Vec<u8>; 2] {
        let mut pool = sample_pool_cfg();
        pool.boot = entries;
        offer_and_ack_from(pool, disc)
    }

    fn offer_and_ack_from(pool: DhcpPoolConfig, disc: &Packet) -> [Vec<u8>; 2] {
        let mut cfg = sample_dhcp_cfg();
        cfg.pool[0] = pool;
        let pools = pool_defs(&cfg);
        let server_ip = Ipv4Addr::new(192, 0, 2, 2);
        let now = BootMs::new(1_000_000);
        let mut node = fresh_node(now);
        let mut book = LeaseBook::default();
        let mut gate = WriteGate::default();
        let mut ask = |frame: &Packet| {
            let (pool, pool_cfg) = (&pools[0], &cfg.pool[0]);
            let out = serve_at(
                &mut node, &mut book, &mut gate, pool, pool_cfg, server_ip, frame, now,
            );
            out.immediate_reply.or(out.queued_reply).unwrap().payload
        };
        let offer = ask(disc);
        let ack = ask(&Packet {
            msg_type: MessageType::Request,
            requested: Some(Ipv4Addr::new(offer[16], offer[17], offer[18], offer[19])),
            server_id: Some(server_ip),
            ..disc.clone()
        });
        [offer, ack]
    }

    fn boot_pkt(vendor: &[u8], arch: Option<u16>, user: &[u8]) -> Packet {
        let none = Ipv4Addr::UNSPECIFIED;
        Packet {
            vendor_class: vendor.to_vec(),
            arch,
            user_class: user.to_vec(),
            ..pkt(
                MessageType::Discover,
                [2, 0, 0, 0, 0, 0x41],
                none,
                None,
                None,
            )
        }
    }

    /// REQ: OPS-906 (T52.2 AC1) - each client type gets its own entry in the OFFER and the ACK, and
    /// iPXE wins over `PXEClient`.
    #[test]
    fn ops_906_each_boot_client_gets_its_entry() {
        let has = |b: &[u8], text: &str| b.windows(text.len()).any(|w| w == text.as_bytes());
        for (vendor, arch, user, want) in [
            (&b"PXEClient:Arch:00000"[..], 0, &b""[..], "bios.kpxe"),
            (b"PXEClient:Arch:00007", 7, b"", "x64.efi"),
            (
                b"HTTPClient:Arch:00016",
                16,
                b"",
                "http://192.0.2.20/x64.efi",
            ),
            (
                b"PXEClient:Arch:00000",
                0,
                b"iPXE",
                "http://192.0.2.20/menu.ipxe",
            ),
        ] {
            let p = boot_pkt(vendor, Some(arch), user);
            for reply in offer_and_ack(boot_entries(), &p) {
                assert!(has(&reply, want), "{want}");
                for other in ["bios.kpxe", "PXEClient", "menu.ipxe"] {
                    assert_eq!(has(&reply, other), want.ends_with(other), "{want}: {other}");
                }
                assert_eq!(has(&reply, "HTTPClient"), vendor.starts_with(b"HTTP"));
            }
        }
    }

    /// REQ: OPS-906 (T52.2 AC2) - a client that matches no entry gets the same bytes with and
    /// without entries, over generated clients.
    #[test]
    fn ops_906_a_client_without_an_entry_gets_the_same_bytes() {
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let vendors: [&[u8]; 6] = [
            b"",
            b"MSFT 5.0",
            b"android-dhcp-16",
            b"PXEClient",
            b"HTTPClient",
            b"ubnt",
        ];
        let users: [&[u8]; 4] = [b"", b"ipxe", b"iPXE2", b"\x05iPXE"];
        let archs = [
            None,
            Some(2),
            Some(6),
            Some(11),
            Some(19),
            Some(7),
            Some(16),
            Some(0),
        ];
        let mut compared = 0;
        for _ in 0..2_000 {
            let vendor = vendors[usize::try_from(next(6)).unwrap()];
            let user = users[usize::try_from(next(4)).unwrap()];
            let arch = archs[usize::try_from(next(8)).unwrap()];
            let mut p = boot_pkt(vendor, arch, user);
            p.xid = u32::try_from(next(1 << 32)).unwrap();
            p.max_size = (next(2) == 0).then(|| u16::try_from(next(1600)).unwrap());
            p.machine_id = (next(2) == 0).then_some([9; 17]);
            if boot_for(&boot_entries(), &p).is_some() {
                continue;
            }
            compared += 1;
            assert_eq!(
                offer_and_ack(boot_entries(), &p),
                offer_and_ack(Vec::new(), &p)
            );
        }
        assert!(compared > 1_000, "{compared}");
    }

    /// The value of option `code` in a reply.
    fn option_of(reply: &[u8], code: u8) -> Option<Vec<u8>> {
        let mut rest = reply.get(240..)?;
        while let [c, len, tail @ ..] = rest {
            if *c == 255 {
                break;
            }
            let (v, next) = tail.split_at_checked(usize::from(*len))?;
            if *c == code {
                return Some(v.to_vec());
            }
            rest = next;
        }
        None
    }

    fn vendor_pool() -> DhcpPoolConfig {
        let text = |s: &str| SafeString::new(s).unwrap();
        let entry = |class: &str| DhcpVendorEntry {
            class: text(class),
            controller: None,
            sub_options: Vec::new(),
            tftp_name: None,
            tftp_servers: Vec::new(),
        };
        let mut pool = sample_pool_cfg();
        pool.vendor = vec![
            DhcpVendorEntry {
                controller: Some(Ipv4Addr::new(192, 0, 2, 30)),
                ..entry("ubnt")
            },
            DhcpVendorEntry {
                tftp_name: Some(text("any.example.com")),
                ..entry("examplephone")
            },
            DhcpVendorEntry {
                tftp_servers: vec![Ipv4Addr::new(192, 0, 2, 31)],
                ..entry("examplephone-7")
            },
        ];
        pool
    }

    /// REQ: OPS-907 (T52.3 AC1, AC2) - the longest class that a device's option 60 starts with
    /// wins, in the OFFER and the ACK, and the UniFi preset is `01 04` and the address.
    #[test]
    fn ops_907_the_longest_vendor_class_wins() {
        let name = b"any.example.com".to_vec();
        for (class, want) in [
            (&b"ubnt"[..], [Some(vec![1, 4, 192, 0, 2, 30]), None, None]),
            (b"examplephone-6", [None, Some(name), None]),
            (b"examplephone-7.1", [None, None, Some(vec![192, 0, 2, 31])]),
            (b"Ubnt", [None, None, None]),
            (b"xubnt", [None, None, None]),
        ] {
            for reply in offer_and_ack_from(vendor_pool(), &boot_pkt(class, None, b"")) {
                let got = [43, 66, 150].map(|code| option_of(&reply, code));
                assert_eq!(got, want, "{class:?}");
            }
        }
    }

    /// REQ: OPS-907 (T52.3 AC1) - a device without a match gets the same bytes with and without
    /// entries, and so does a boot client.
    #[test]
    fn ops_907_a_device_without_a_match_gets_the_same_bytes() {
        let classes: [&[u8]; 8] = [
            b"",
            b"MSFT 5.0",
            b"android-dhcp-16",
            b"UBNT",
            b"ubn",
            b"PXEClient",
            b"HTTPClient",
            b"\xff\0",
        ];
        for class in classes {
            for arch in [None, Some(0), Some(7), Some(16)] {
                for size in [None, Some(576), Some(1500)] {
                    let mut p = boot_pkt(class, arch, b"");
                    p.max_size = size;
                    assert_eq!(
                        offer_and_ack_from(vendor_pool(), &p),
                        offer_and_ack_from(sample_pool_cfg(), &p),
                        "{class:?} {arch:?} {size:?}"
                    );
                }
            }
        }
        // iPXE that also names a class of the list keeps to the boot list.
        let p = boot_pkt(b"ubnt", None, b"iPXE");
        assert_eq!(
            offer_and_ack_from(vendor_pool(), &p),
            offer_and_ack_from(sample_pool_cfg(), &p)
        );
    }

    /// The four-byte value of option `code` in a reply.
    fn option_u32(reply: &[u8], code: u8) -> Option<u32> {
        let mut rest = reply.get(240..)?;
        while let [c, len, tail @ ..] = rest {
            if *c == 255 {
                break;
            }
            let v = tail.get(..usize::from(*len))?;
            if *c == code {
                return Some(u32::from_be_bytes(v.try_into().ok()?));
            }
            rest = tail.get(usize::from(*len)..)?;
        }
        None
    }

    /// REQ: OPS-008 - a pool's `t1_secs` and `t2_secs` reach the client in options 58 and 59 with
    /// the first full lease. The first grant (15 minutes, rule 4) and a pool without them keep one
    /// half and seven eighths of the time granted.
    #[test]
    fn ops_008_configured_t1_t2_reach_the_client() {
        for (t1, t2, want) in [
            (Some(3_600), Some(7_200), (3_600, 7_200)),
            (Some(3_600), None, (3_600, 75_600)),
            (None, Some(80_000), (43_200, 80_000)),
            (None, None, (43_200, 75_600)),
        ] {
            let mut cfg = sample_dhcp_cfg();
            cfg.pool[0].t1_secs = t1;
            cfg.pool[0].t2_secs = t2;
            let pools = pool_defs(&cfg);
            let server_ip = Ipv4Addr::new(192, 0, 2, 2);
            let now = BootMs::new(1_000_000);
            let mut node = fresh_node(now);
            let mut book = LeaseBook::default();
            let mut gate = WriteGate::default();
            let mac = [0x02, 0, 0, 0, 0, 0x31];
            let mut ask = |frame: &Packet, at: BootMs| {
                let out = serve_at(
                    &mut node,
                    &mut book,
                    &mut gate,
                    &pools[0],
                    &cfg.pool[0],
                    server_ip,
                    frame,
                    at,
                );
                out.immediate_reply.or(out.queued_reply).unwrap().payload
            };
            let unset = Ipv4Addr::UNSPECIFIED;
            let offer = ask(&pkt(MessageType::Discover, mac, unset, None, None), now);
            let addr = Ipv4Addr::new(offer[16], offer[17], offer[18], offer[19]);
            let sel = pkt(
                MessageType::Request,
                mac,
                unset,
                Some(addr),
                Some(server_ip),
            );
            let ack = ask(&sel, now);
            let renew = pkt(MessageType::Request, mac, addr, None, None);
            let renewed = ask(&renew, now.plus(450_000));
            for (reply, times) in [
                (&offer, (900, 450, 784)),
                (&ack, (900, 450, 784)),
                (&renewed, (86_400, want.0, want.1)),
            ] {
                let got = [51, 58, 59].map(|code| option_u32(reply, code));
                let times = [times.0, times.1, times.2].map(Some);
                assert_eq!(got, times, "t1 {t1:?}, t2 {t2:?}");
            }
        }
    }

    /// non-holder is ignored (rule 9).
    #[test]
    fn ops_905_decline_marks_abandoned() {
        let dir = tempfile::tempdir().unwrap();
        let paths = DhcpPaths::in_dir(dir.path());
        let rec_file = paths.record_file();
        let (mut store, _) = DhcpStore::open(&paths.store, 0).unwrap();
        let cfg = sample_dhcp_cfg();
        let pools = pool_defs(&cfg);
        let pool_cfg = &cfg.pool[0];
        let server_ip = Ipv4Addr::new(192, 0, 2, 2);
        let leased_ip = Ipv4Addr::new(192, 0, 2, 100);
        let now = BootMs::new(10_000);

        let mut node = fresh_node(now);
        let mut book = LeaseBook::default();
        let mut gate = WriteGate::default();
        let mut pending = PendingCommit::default();
        let mut record = NodeRecord::single(0, 1, 15 * MIN, 24 * HOUR);
        let holder_mac = [0x02, 0, 0, 0, 0, 0x11];
        let other_mac = [0x02, 0, 0, 0, 0, 0x22];

        // Grant 192.0.2.100 to holder.
        let disc = pkt(
            MessageType::Discover,
            holder_mac,
            Ipv4Addr::UNSPECIFIED,
            None,
            None,
        );
        let _ = serve_at(
            &mut node, &mut book, &mut gate, &pools[0], pool_cfg, server_ip, &disc, now,
        );
        let sel = pkt(
            MessageType::Request,
            holder_mac,
            Ipv4Addr::UNSPECIFIED,
            Some(leased_ip),
            Some(server_ip),
        );
        let ack_out = serve_at(
            &mut node, &mut book, &mut gate, &pools[0], pool_cfg, server_ip, &sel, now,
        );
        assert!(ack_out.queued_reply.is_some());
        pending.push_effects(&ack_out.effects, Some(&mut record), 0, now);
        let _ = pending
            .flush(Some(&mut store), &rec_file, Some(&record), now)
            .unwrap();

        // Forged DECLINE from a different MAC is ignored.
        let forged = pkt(
            MessageType::Decline,
            other_mac,
            Ipv4Addr::UNSPECIFIED,
            Some(leased_ip),
            Some(server_ip),
        );
        let forged_out = serve_at(
            &mut node,
            &mut book,
            &mut gate,
            &pools[0],
            pool_cfg,
            server_ip,
            &forged,
            now.plus(1_000),
        );
        assert_eq!(forged_out.effects.len(), 0);
        assert_eq!(book.rows[&leased_ip].state, LeaseState::Active);

        // Holder's DECLINE marks 192.0.2.100 ABANDONED with client = None.
        let decline = pkt(
            MessageType::Decline,
            holder_mac,
            Ipv4Addr::UNSPECIFIED,
            Some(leased_ip),
            Some(server_ip),
        );
        let dec_out = serve_at(
            &mut node,
            &mut book,
            &mut gate,
            &pools[0],
            pool_cfg,
            server_ip,
            &decline,
            now.plus(2_000),
        );
        assert!(dec_out.immediate_reply.is_none() && dec_out.queued_reply.is_none());
        pending.push_effects(&dec_out.effects, Some(&mut record), 0, now.plus(2_000));
        let _ = pending
            .flush(Some(&mut store), &rec_file, Some(&record), now.plus(2_000))
            .unwrap();

        let row = &book.rows[&leased_ip];
        assert_eq!(row.state, LeaseState::Abandoned);
        assert!(row.client.is_none());
        let persisted = store.load().unwrap();
        let p_row = persisted.rows.iter().find(|r| r.addr == leased_ip).unwrap();
        assert_eq!(p_row.state, LeaseState::Abandoned);
        assert!(p_row.client.is_none());
    }

    /// REQ: CLU-903 (AC5) - an emptied/lost lease store starts `Wl`, stops new grants
    /// (DISCOVER/SELECTING get silence), and still renews REBINDING clients up to MCLT.
    #[test]
    fn clu_903_emptied_store_stops_new_still_renews_rebinding() {
        let dir = tempfile::tempdir().unwrap();
        let paths = DhcpPaths::in_dir(dir.path());
        let cfg = sample_dhcp_cfg();
        let pools = pool_defs(&cfg);
        let pool_cfg = &cfg.pool[0];
        let server_ip = Ipv4Addr::new(192, 0, 2, 2);
        let now = BootMs::new(50_000);

        // Existing record file from a previous serving run, but dhcp.db is absent (emptied/lost).
        let rec = NodeRecord::single(0, 1, 15 * MIN, 24 * HOUR);
        paths
            .record_file()
            .write(&rec, BootMs::new(40_000))
            .unwrap();

        let mut opened = open_and_start(dir.path(), &cfg, 0, now);
        assert!(
            opened.node_state.book.any_running(now),
            "emptied store beside an existing record must start Wl"
        );
        let mut book = LeaseBook::from_loaded(opened.rows.clone(), opened.reuse.clone(), 1);
        let mut gate = WriteGate::default();

        // New DISCOVER gets silence during Wl.
        let disc = pkt(
            MessageType::Discover,
            [0x02, 0, 0, 0, 0, 0x31],
            Ipv4Addr::UNSPECIFIED,
            None,
            None,
        );
        let d_out = process_serving_packet(
            &mut opened.node_state,
            &mut book,
            &mut gate,
            &pools[0],
            pool_cfg,
            server_ip,
            0,
            &disc,
            None,
            0,
            68,
            67,
            None,
            |_| None,
            now,
        );
        assert!(d_out.immediate_reply.is_none() && d_out.queued_reply.is_none());
        assert!(d_out.unanswered);

        // REBINDING client with ciaddr and no option 50 STILL renews up to MCLT.
        let rebind = pkt(
            MessageType::Request,
            [0x02, 0, 0, 0, 0, 0x32],
            Ipv4Addr::new(192, 0, 2, 105),
            None,
            None,
        );
        let r_out = process_serving_packet(
            &mut opened.node_state,
            &mut book,
            &mut gate,
            &pools[0],
            pool_cfg,
            server_ip,
            0,
            &rebind,
            Some(Ipv4Addr::BROADCAST),
            0,
            68,
            67,
            None,
            |_| None,
            now,
        );
        assert!(
            r_out.queued_reply.is_some(),
            "REBINDING must receive DHCPACK during Wl"
        );
        assert!(r_out.renewed_in_wait);
        assert_eq!(
            book.rows[&Ipv4Addr::new(192, 0, 2, 105)].client,
            Some(ClientKey::Mac([0x02, 0, 0, 0, 0, 0x32]))
        );
    }

    /// REQ: CLU-903 (AC11) - taking over another server's pool starts `Wl` and grants no new
    /// address until `Wl` ends (while continuing to renew REBINDING clients).
    #[test]
    fn clu_903_takeover_no_new_address_until_wl_end() {
        let cfg = sample_dhcp_cfg();
        let pools = pool_defs(&cfg);
        let pool_cfg = &cfg.pool[0];
        let server_ip = Ipv4Addr::new(192, 0, 2, 2);
        let t0 = BootMs::new(10_000);

        let mut node = fresh_node(t0);
        let mut book = LeaseBook::default();
        let mut gate = WriteGate::default();

        // Takeover starts Wl.
        let fx = begin_takeover(&mut node, t0);
        assert_ne!(fx.len(), 0);
        assert!(node.book.any_running(t0));

        // While Wl runs: DISCOVER gets silence.
        let disc = pkt(
            MessageType::Discover,
            [0x02, 0, 0, 0, 0, 0x41],
            Ipv4Addr::UNSPECIFIED,
            None,
            None,
        );
        let during = process_serving_packet(
            &mut node,
            &mut book,
            &mut gate,
            &pools[0],
            pool_cfg,
            server_ip,
            0,
            &disc,
            None,
            0,
            68,
            67,
            None,
            |_| None,
            t0.plus(5_000),
        );
        assert!(during.immediate_reply.is_none() && during.queued_reply.is_none());

        // Advance past Wl end and tick.
        let wl_end = node.book.longest(t0).unwrap().until;
        let after = wl_end.plus(1_000);
        let (next_node, _tick_fx) = step(node, Event::Tick, after);
        node = next_node;
        assert!(!node.book.any_running(after));

        // Now DISCOVER yields DHCPOFFER.
        let offered = process_serving_packet(
            &mut node,
            &mut book,
            &mut gate,
            &pools[0],
            pool_cfg,
            server_ip,
            0,
            &disc,
            None,
            0,
            68,
            67,
            None,
            |_| None,
            after,
        );
        assert!(
            offered.immediate_reply.is_some(),
            "DISCOVER must receive OFFER once Wl ends"
        );
    }

    /// REQ: OPS-905 - listen-only mode evaluates packets read-only through the pure rules and
    /// records exact `WouldHaveDone` entries without mutating leases or transmitting anything.
    #[test]
    fn ops_905_listen_only_records_would_have_done() {
        let cfg = sample_dhcp_cfg();
        let pools = pool_defs(&cfg);
        let server_ip = Ipv4Addr::new(192, 0, 2, 2);
        let now = BootMs::new(10_000);
        let node = fresh_node(now);
        let book = LeaseBook::default();
        let mut obs = ObserveState::default();

        let disc = pkt(
            MessageType::Discover,
            [0x02, 0, 0, 0, 0, 0x51],
            Ipv4Addr::UNSPECIFIED,
            None,
            None,
        );
        let whd = evaluate_listen_only(&node, &book, &pools[0], server_ip, &disc, None, 0, now)
            .expect("DISCOVER produces WouldHaveDone");
        assert_eq!(whd.action, "would-offer");
        assert_eq!(whd.ip, Some(Ipv4Addr::new(192, 0, 2, 100)));
        assert_eq!(whd.reason, "listen-only");
        obs.push_would_have_done(whd);

        // Book and node were NOT mutated.
        assert!(book.rows.is_empty());
        assert!(book.offers.is_empty());
        assert_eq!(obs.snapshot().would_have_done.len(), 1);
    }

    /// REQ: OPS-905 - `recheck_serving_guard` uses `switch_on_check` and maps refusals cleanly.
    #[test]
    fn ops_905_recheck_serving_guard_maps_refusals() {
        let cfg = sample_dhcp_cfg();
        let t0 = BootMs::new(1_000);
        let node = fresh_node(t0);
        let mut obs = ObserveState::default();

        // Under 10-minute minimum -> refused with MinimumListenOnly.
        let r1 = recheck_serving_guard(&cfg, "lan", &node, &obs, &[], &[], t0.plus(60_000));
        let SwitchOnOutcome::Refused(reasons1) = r1 else {
            panic!("expected refusal under minimum");
        };
        assert!(matches!(
            refusal_to_held_back(&reasons1),
            HeldBack::MinimumListenOnly { .. }
        ));

        // Past minimum with foreign server seen -> refused with OtherServerSeen.
        obs.insert_server(crate::dhcp::observe::ServerSeenRecord {
            pool: "lan".to_owned(),
            server: Ipv4Addr::new(192, 0, 2, 254),
            last_seen: t0.plus(5_000),
            count: 1,
        });
        let r2 = recheck_serving_guard(&cfg, "lan", &node, &obs, &[], &[], t0.plus(700_000));
        let SwitchOnOutcome::Refused(reasons2) = r2 else {
            panic!("expected refusal with foreign server");
        };
        assert_eq!(refusal_to_held_back(&reasons2), HeldBack::OtherServerSeen);

        // Past minimum with no blockers -> Allowed.
        let clean_obs = ObserveState::default();
        let r3 = recheck_serving_guard(&cfg, "lan", &node, &clean_obs, &[], &[], t0.plus(700_000));
        assert!(matches!(r3, SwitchOnOutcome::Allowed { .. }));

        // Unreadable UniFi gateway under owner Q1 Option B (`WarnAndAudit`): allowed with warning
        // naming the gateway (while DHCPUnifiUnreadable alert fires until a read succeeds).
        let mut unreadable_obs = ObserveState::default();
        unreadable_obs.set_unifi_unreadable(true);
        let routers = vec!["udm".to_owned()];
        let r4 = recheck_serving_guard(
            &cfg,
            "lan",
            &node,
            &unreadable_obs,
            &[],
            &routers,
            t0.plus(700_000),
        );
        match r4 {
            SwitchOnOutcome::Allowed { warnings } => {
                assert!(warnings.iter().any(|w| w.contains("udm")));
            }
            SwitchOnOutcome::Refused(r) => {
                panic!("expected WarnAndAudit to allow with warning, got {r:?}")
            }
        }
        let _ = BTreeMap::<Ipv4Addr, BootMs>::new();
    }

    /// REQ: OPS-008 (T51.8 AC1 & AC2) — a relayed pool selects by `giaddr` with no local NIC on
    /// `pool.network`, replies unicast to `(giaddr, 67)` with option 54 set to the node's own
    /// non-VIP address, keeps direct LAN packets isolated from relayed pools, handles direct
    /// unicast T1 renewals (`giaddr == 0`) for bound relayed clients, and attributes listen-only
    /// relayed traffic to the matching relayed pool.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn ops_008_t51_8_ac1_ac2_relayed_pool_grants_and_replies_to_giaddr_67() {
        let mut vlan20_cfg = sample_pool_cfg();
        vlan20_cfg.name = SafeString::new("vlan20").unwrap();
        vlan20_cfg.network = SafeString::new("10.20.0.0/24").unwrap();
        vlan20_cfg.range_start = Ipv4Addr::new(10, 20, 0, 100);
        vlan20_cfg.range_end = Ipv4Addr::new(10, 20, 0, 120);
        vlan20_cfg.router = Some(Ipv4Addr::new(10, 20, 0, 1));
        vlan20_cfg.relay_agents = vec![SafeString::new("10.20.0.1").unwrap()];

        let cfg = DhcpConfig {
            enabled: true,
            eligible_nodes: Vec::new(),
            pool: vec![sample_pool_cfg(), vlan20_cfg.clone()],
            reservation: Vec::new(),
            v6: wrendns_config::DhcpV6Config::default(),
        };
        let pools = pool_defs(&cfg);
        assert!(!pools[0].is_relayed());
        assert!(pools[1].is_relayed());

        // Host only has NIC on 192.0.2.10/24 (plus a /32 VIP 192.0.2.50/32) — NO NIC on 10.20.0.0/24.
        let ifaces = vec![Ipv4Interface {
            name: "eth0".to_owned(),
            ifindex: 2,
            addrs: vec![
                IfaceAddr {
                    addr: Ipv4Addr::new(192, 0, 2, 10),
                    prefix: 24,
                },
                IfaceAddr {
                    addr: Ipv4Addr::new(192, 0, 2, 50),
                    prefix: 32,
                },
            ],
        }];

        // Relayed DISCOVER from 10.20.0.1 matches vlan20, never direct lan.
        let mut relayed_disc = pkt(
            MessageType::Discover,
            [0x02, 0, 0, 0, 0, 0x20],
            Ipv4Addr::UNSPECIFIED,
            None,
            None,
        );
        relayed_disc.giaddr = Ipv4Addr::new(10, 20, 0, 1);
        let picked = select_pool(
            &relayed_disc,
            &pools,
            Some(Ipv4Addr::new(192, 0, 2, 10)),
            &ifaces,
            Some(2),
        )
        .expect("relayed DISCOVER matches vlan20");
        assert_eq!(picked.0, 1);
        assert_eq!(picked.1.name, "vlan20");

        // Relayed DISCOVER from an unconfigured relay agent is ignored (never falls back to lan).
        let mut unknown_relay = relayed_disc.clone();
        unknown_relay.giaddr = Ipv4Addr::new(10, 99, 0, 1);
        assert!(
            select_pool(
                &unknown_relay,
                &pools,
                Some(Ipv4Addr::new(192, 0, 2, 10)),
                &ifaces,
                Some(2),
            )
            .is_none(),
            "unknown giaddr must never fall back to a direct pool"
        );

        // Direct broadcast DISCOVER on LAN never picks the relayed pool.
        let direct_disc = pkt(
            MessageType::Discover,
            [0x02, 0, 0, 0, 0, 0x21],
            Ipv4Addr::UNSPECIFIED,
            None,
            None,
        );
        let picked_direct = select_pool(
            &direct_disc,
            &pools,
            Some(Ipv4Addr::BROADCAST),
            &ifaces,
            Some(2),
        )
        .expect("direct DISCOVER matches lan");
        assert_eq!(picked_direct.0, 0);
        assert_eq!(picked_direct.1.name, "lan");

        // select_server_ip for relayed pool works with no local NIC on 10.20.0.0/24, skips /32 VIP,
        // and returns ifindex = 0 for routed unicast replies.
        assert_eq!(
            select_server_ip(
                &pools[1],
                &ifaces,
                &[],
                Some(2),
                Some(Ipv4Addr::new(192, 0, 2, 50))
            ),
            Some((Ipv4Addr::new(192, 0, 2, 10), 0))
        );

        // Full relayed DORA: OFFER + ACK go unicast to (10.20.0.1, 67) with yiaddr in 10.20.0.100..=120
        // and option 54 == 192.0.2.10.
        let now = BootMs::new(10_000);
        let mut node = fresh_node(now);
        let mut book = LeaseBook::default();
        let mut gate = WriteGate::default();
        let server_ip = Ipv4Addr::new(192, 0, 2, 10);

        let offer_out = process_serving_packet(
            &mut node,
            &mut book,
            &mut gate,
            &pools[1],
            &vlan20_cfg,
            server_ip,
            0,
            &relayed_disc,
            Some(server_ip),
            0,
            68,
            67,
            None,
            |_| None,
            now,
        );
        let offer = offer_out.immediate_reply.expect("relayed OFFER");
        assert_eq!(
            offer.dest,
            std::net::SocketAddrV4::new(Ipv4Addr::new(10, 20, 0, 1), 67)
        );
        assert_eq!(offer.src_ip, server_ip);
        assert_eq!(offer.ifindex, 0);
        let yiaddr = Ipv4Addr::new(
            offer.payload[16],
            offer.payload[17],
            offer.payload[18],
            offer.payload[19],
        );
        assert!(pools[1].in_dynamic_range(yiaddr), "offered {yiaddr}");
        let giaddr_echo = Ipv4Addr::new(
            offer.payload[24],
            offer.payload[25],
            offer.payload[26],
            offer.payload[27],
        );
        assert_eq!(giaddr_echo, Ipv4Addr::new(10, 20, 0, 1));

        let mut relayed_req = pkt(
            MessageType::Request,
            [0x02, 0, 0, 0, 0, 0x20],
            Ipv4Addr::UNSPECIFIED,
            Some(yiaddr),
            Some(server_ip),
        );
        relayed_req.giaddr = Ipv4Addr::new(10, 20, 0, 1);
        let ack_out = process_serving_packet(
            &mut node,
            &mut book,
            &mut gate,
            &pools[1],
            &vlan20_cfg,
            server_ip,
            0,
            &relayed_req,
            Some(server_ip),
            0,
            68,
            67,
            None,
            |_| None,
            now.plus(500),
        );
        let ack = ack_out.queued_reply.expect("relayed ACK");
        assert_eq!(
            ack.dest,
            std::net::SocketAddrV4::new(Ipv4Addr::new(10, 20, 0, 1), 67)
        );
        assert_ne!(ack_out.effects.len(), 0);

        // RFC 2131 T1 direct unicast renewal from the bound relayed client (`giaddr == 0`,
        // `ciaddr == yiaddr`, unicast `incoming_dst == server_ip`) still matches vlan20 and replies
        // directly to `(yiaddr, 68)`.
        let direct_renew = pkt(
            MessageType::Request,
            [0x02, 0, 0, 0, 0, 0x20],
            yiaddr,
            None,
            None,
        );
        let picked_renew = select_pool(&direct_renew, &pools, Some(server_ip), &ifaces, Some(2))
            .expect("unicast RENEWING matches relayed pool");
        assert_eq!(picked_renew.0, 1);
        let renew_out = process_serving_packet(
            &mut node,
            &mut book,
            &mut gate,
            &pools[1],
            &vlan20_cfg,
            server_ip,
            0,
            &direct_renew,
            Some(server_ip),
            0,
            68,
            67,
            None,
            |_| None,
            now.plus(30_000),
        );
        let renew_ack = renew_out.queued_reply.expect("unicast renewal ACK");
        assert_eq!(renew_ack.dest, std::net::SocketAddrV4::new(yiaddr, 68));

        // Listen-only observation of a relayed SELECTING for a foreign server attributes it to
        // vlan20 (and ignores an unknown relay).
        let mut obs = ObserveState::default();
        let mut foreign_sel = pkt(
            MessageType::Request,
            [0x02, 0, 0, 0, 0, 0x22],
            Ipv4Addr::UNSPECIFIED,
            Some(Ipv4Addr::new(10, 20, 0, 105)),
            Some(Ipv4Addr::new(10, 20, 0, 254)),
        );
        foreign_sel.giaddr = Ipv4Addr::new(10, 20, 0, 1);
        let _ = crate::dhcp::observe::observe_packet(
            &foreign_sel,
            &[server_ip],
            &pools,
            &mut obs,
            now,
            0,
        );
        assert_eq!(obs.servers_for("vlan20").len(), 1);
        assert_eq!(obs.servers_for("lan").len(), 0);
    }
}
