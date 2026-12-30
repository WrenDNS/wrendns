// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-905, ADR-907 (T51.3 stage 3, ADR-1132) — active "Check now" DHCPDISCOVER probe and
//! deterministic locally administered probe MAC.
//!
//! "Check now" sends ONE `DHCPDISCOVER` from a short-lived UDP port 68 socket with no reuse
//! option (`SO_REUSEADDR`/`SO_REUSEPORT` are never set) to detect a silent foreign DHCP server.
//! It is an exception to ADR-907 that may run ONLY on an administrator's button press:
//! [`AdminPress`] holds a private field with one `pub(crate)` constructor whose single call site
//! is `ApiBackend::dhcp_check_now` (enforced by `ops_905_check_now_only_from_admin_route`).
//!
//! Probe MAC scheme: `0x02` (locally administered unicast) followed by the first 5 bytes of
//! `blake3("wrendns:dhcp-probe:<node_id>")`. Every inventory/router/DHCP conflict path skips
//! this MAC so a press never creates an inventory row, `new_device`, `ip_conflict`, or
//! `ABANDONED` lease.

use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::RwLock;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use wrendns_dhcp::rules::pick::PoolDef;
use wrendns_dhcp::wire::MAGIC;

/// Default listen window while collecting `DHCPOFFER` replies to one `DHCPDISCOVER`.
const DEFAULT_WINDOW: Duration = Duration::from_secs(2);

/// The probe MACs this process has used (checked by discovery, routers, and DHCP conflict filters
/// so a probe press never pollutes inventory or conflict tables). One for each name the node has
/// had, almost always one: a MAC is never taken out, because a neighbour table or a lease can still
/// hold it after a rename, and because no caller may take away another's (#544).
static PROBE_MACS: RwLock<Vec<[u8; 6]>> = RwLock::new(Vec::new());

/// Proof that an administrator pressed "Check now" on an authenticated admin route.
#[derive(Debug)]
pub(crate) struct AdminPress {
    _priv: (),
}

impl AdminPress {
    /// Mints an admin-press proof. Only `ApiBackend::dhcp_check_now` and
    /// `dhcp_v6_check_now` may call this (T51.3 AC14, T52.5).
    pub(crate) const fn from_admin_route() -> Self {
        Self { _priv: () }
    }

    #[cfg(test)]
    pub(crate) const fn for_tests() -> Self {
        Self { _priv: () }
    }
}

/// Result of a "Check now" probe.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProbeReply {
    /// Server identifiers of any DHCPv4 servers that answered the DISCOVER.
    pub(crate) servers: Vec<Ipv4Addr>,
    /// Locally administered MAC used for the probe (`aa:bb:cc:dd:ee:ff`).
    pub(crate) probe_mac: String,
}

/// Deterministic locally administered unicast probe MAC for `node`:
/// `0x02` followed by the first 5 bytes of `blake3("wrendns:dhcp-probe:<node>")`.
#[must_use]
pub(crate) fn probe_mac(node: &str) -> [u8; 6] {
    let input = format!("wrendns:dhcp-probe:{node}");
    let hash = blake3::hash(input.as_bytes());
    let [b0, b1, b2, b3, b4, ..] = *hash.as_bytes();
    [0x02, b0, b1, b2, b3, b4]
}

/// Formats a 6-byte MAC as lowercase colon-separated hex (`aa:bb:cc:dd:ee:ff`).
#[must_use]
pub(crate) fn format_mac(mac: [u8; 6]) -> String {
    let [m0, m1, m2, m3, m4, m5] = mac;
    format!("{m0:02x}:{m1:02x}:{m2:02x}:{m3:02x}:{m4:02x}:{m5:02x}")
}

/// Registers this node's probe MAC so discovery, router rebuild, and DHCP conflict
/// observations ignore it.
pub(crate) fn register_probe_mac(node: &str) {
    let mac = probe_mac(node);
    if let Ok(mut g) = PROBE_MACS.write()
        && !g.contains(&mac)
    {
        g.push(mac);
    }
}

/// Whether `mac` is a probe MAC that this node registered.
#[must_use]
pub(crate) fn is_probe_mac(mac: [u8; 6]) -> bool {
    PROBE_MACS.read().is_ok_and(|g| g.contains(&mac))
}

/// Whether a MAC string (`aa:bb:cc:dd:ee:ff` or `aa-bb-...`) matches this node's probe MAC.
#[must_use]
pub(crate) fn is_probe_mac_str(s: &str) -> bool {
    crate::discovery::sources::parse_mac(s).is_some_and(is_probe_mac)
}

fn put(buf: &mut [u8], at: usize, bytes: &[u8]) {
    if let Some(dst) = buf.get_mut(at..at.saturating_add(bytes.len())) {
        dst.copy_from_slice(bytes);
    }
}

/// Builds a minimal RFC 2131 `DHCPDISCOVER` frame for `mac` and `xid` (panic-free, no indexing).
fn build_discover(mac: [u8; 6], xid: u32) -> Vec<u8> {
    let mut buf = vec![0u8; 300];
    put(&mut buf, 0, &[1, 1, 6]); // BOOTREQUEST, Ethernet, hlen=6
    put(&mut buf, 4, &xid.to_be_bytes());
    put(&mut buf, 10, &0x8000u16.to_be_bytes()); // broadcast flag
    put(&mut buf, 28, &mac);
    put(&mut buf, 236, &MAGIC);
    // Option 53 = DISCOVER (1), Option 55 = PRL (mask, router, dns, server-id), Option 255 = End
    put(&mut buf, 240, &[53, 1, 1, 55, 4, 1, 3, 6, 54, 255]);
    buf
}

/// Result of parsing a candidate `BOOTREPLY` `DHCPOFFER` for a `Check now` probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OfferParse {
    NotOffer,
    Offer { server_id: Option<Ipv4Addr> },
}

/// Parses a `BOOTREPLY` (`op = 2`) `DHCPOFFER` matching `expected_xid`. Panic-free
/// (`deny(clippy::indexing_slicing)`).
fn parse_offer_server_id(buf: &[u8], expected_xid: u32) -> OfferParse {
    if buf.len() < 240 || buf.first() != Some(&2) {
        return OfferParse::NotOffer;
    }
    let Ok(xid_bytes): Result<[u8; 4], _> = buf.get(4..8).unwrap_or_default().try_into() else {
        return OfferParse::NotOffer;
    };
    if u32::from_be_bytes(xid_bytes) != expected_xid {
        return OfferParse::NotOffer;
    }
    if buf.get(236..240) != Some(MAGIC.as_slice()) {
        return OfferParse::NotOffer;
    }
    let mut is_offer = false;
    let mut server_id = None;
    let mut i = 240usize;
    while let Some(&code) = buf.get(i) {
        if code == 255 {
            break;
        }
        i = i.saturating_add(1);
        if code == 0 {
            continue;
        }
        let Some(&len_b) = buf.get(i) else {
            return OfferParse::NotOffer;
        };
        let len = usize::from(len_b);
        let start = i.saturating_add(1);
        let Some(end) = start.checked_add(len) else {
            return OfferParse::NotOffer;
        };
        let Some(data) = buf.get(start..end) else {
            return OfferParse::NotOffer;
        };
        if code == 53 && data == [2] {
            is_offer = true;
        } else if code == 54
            && let Ok(octets) = <[u8; 4]>::try_from(data)
        {
            server_id = Some(Ipv4Addr::from(octets));
        }
        i = end;
    }
    if is_offer {
        OfferParse::Offer { server_id }
    } else {
        OfferParse::NotOffer
    }
}

/// Picks non-container IPv4 interface indices matching configured `pools` (falling back to any
/// non-loopback, non-container IPv4 interface when no interface matches a pool subnet).
fn probe_ifindices(pools: &[PoolDef]) -> Vec<u32> {
    let ifaces = wrendns_net::ipv4_interfaces().unwrap_or_default();
    let mut matched = Vec::new();
    let mut fallback = Vec::new();
    for iface in &ifaces {
        if iface.ifindex == 0 || crate::discovery::sources::is_container_or_overlay(&iface.name) {
            continue;
        }
        let has_non_loopback = iface.addrs.iter().any(|a| !a.addr.is_loopback());
        if !has_non_loopback {
            continue;
        }
        if pools
            .iter()
            .any(|p| iface.addrs.iter().any(|a| p.in_network(a.addr)))
        {
            if !matched.contains(&iface.ifindex) {
                matched.push(iface.ifindex);
            }
        } else if !fallback.contains(&iface.ifindex) {
            fallback.push(iface.ifindex);
        }
    }
    if matched.is_empty() {
        fallback
    } else {
        matched
    }
}

/// Runs one active `Check now` probe on UDP port 68 (`0.0.0.0:68` -> `255.255.255.255:67`).
///
/// Opens a short-lived socket with NO `SO_REUSEADDR` and NO `SO_REUSEPORT`. If port 68 is
/// already held (e.g., by a host DHCP client), returns an error and sends nothing. Sends via
/// `IP_PKTINFO` (`ipi_ifindex`) on each pool's interface so probing works on isolated networks
/// without a default route and on multi-homed hosts.
pub(crate) async fn run(
    press: AdminPress,
    node: &str,
    pools: &[PoolDef],
) -> Result<ProbeReply, String> {
    let _ = press;
    let mac = probe_mac(node);
    register_probe_mac(node);

    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68);
    let dest = SocketAddrV4::new(Ipv4Addr::BROADCAST, 67);

    // Explicitly do NOT set SO_REUSEADDR or SO_REUSEPORT so a host DHCP client on port 68 is
    // never collided with.
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("cannot create probe socket: {e}"))?;
    sock.set_nonblocking(true)
        .map_err(|e| format!("cannot configure probe socket: {e}"))?;
    sock.set_broadcast(true)
        .map_err(|e| format!("cannot enable broadcast on probe socket: {e}"))?;
    if let Err(e) = sock.bind(&SocketAddr::V4(bind_addr).into()) {
        if e.kind() == ErrorKind::AddrInUse {
            return Err(format!(
                "cannot run Check now: UDP port {} is already in use on this host (no packet sent)",
                bind_addr.port()
            ));
        }
        return Err(format!(
            "cannot bind UDP {bind_addr} for Check now (no packet sent): {e}"
        ));
    }

    let std_udp: UdpSocket = sock.into();
    let udp = tokio::net::UdpSocket::from_std(std_udp)
        .map_err(|e| format!("cannot register probe socket: {e}"))?;
    let xid: u32 = rand::random();
    let frame = build_discover(mac, xid);

    let targets = probe_ifindices(pools);
    if targets.is_empty() {
        udp.send_to(&frame, dest)
            .await
            .map_err(|e| format!("cannot send DHCPDISCOVER probe: {e}"))?;
    } else {
        let mut sent = 0usize;
        let mut last_err = None;
        for ifindex in targets {
            match wrendns_net::send_v4_pktinfo(&udp, &frame, dest, Ipv4Addr::UNSPECIFIED, ifindex)
                .await
            {
                Ok(_) => sent = sent.saturating_add(1),
                Err(e) => last_err = Some(e),
            }
        }
        if sent == 0 {
            let detail =
                last_err.map_or_else(|| "no usable interface".to_owned(), |e| e.to_string());
            return Err(format!("cannot send DHCPDISCOVER probe: {detail}"));
        }
    }

    let deadline = tokio::time::Instant::now() + DEFAULT_WINDOW;
    let mut servers = BTreeSet::new();
    let mut buf = [0u8; 1500];
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let rem = deadline.saturating_duration_since(now);
        match tokio::time::timeout(rem, udp.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                if let Some(OfferParse::Offer { server_id: opt_sid }) =
                    buf.get(..n).map(|s| parse_offer_server_id(s, xid))
                {
                    let srv = opt_sid.or(match src {
                        SocketAddr::V4(v4) => Some(*v4.ip()),
                        SocketAddr::V6(_) => None,
                    });
                    if let Some(ip) = srv.filter(|a| !a.is_unspecified()) {
                        servers.insert(ip);
                    }
                }
            }
            Ok(Err(_)) | Err(_) => break,
        }
    }

    Ok(ProbeReply {
        servers: servers.into_iter().collect(),
        probe_mac: format_mac(mac),
    })
}

/// Parameterized synchronous probe runner used by unit tests on loopback ephemeral ports.
#[cfg(test)]
#[expect(
    clippy::needless_pass_by_value,
    reason = "AdminPress is a single-use capability token proving an admin route press"
)]
pub(crate) fn run_on(
    press: AdminPress,
    node: &str,
    bind_addr: SocketAddrV4,
    dest: SocketAddrV4,
    window: Duration,
) -> Result<ProbeReply, String> {
    let _ = press;
    let mac = probe_mac(node);
    register_probe_mac(node);

    // Explicitly do NOT set SO_REUSEADDR or SO_REUSEPORT so a host DHCP client on port 68 is
    // never collided with.
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("cannot create probe socket: {e}"))?;
    sock.set_broadcast(true)
        .map_err(|e| format!("cannot enable broadcast on probe socket: {e}"))?;
    if let Err(e) = sock.bind(&SocketAddr::V4(bind_addr).into()) {
        if e.kind() == ErrorKind::AddrInUse {
            return Err(format!(
                "cannot run Check now: UDP port {} is already in use on this host (no packet sent)",
                bind_addr.port()
            ));
        }
        return Err(format!(
            "cannot bind UDP {bind_addr} for Check now (no packet sent): {e}"
        ));
    }

    let udp: UdpSocket = sock.into();
    let xid: u32 = rand::random();
    let frame = build_discover(mac, xid);
    udp.send_to(&frame, dest)
        .map_err(|e| format!("cannot send DHCPDISCOVER probe: {e}"))?;

    let deadline = std::time::Instant::now() + window;
    let mut servers = BTreeSet::new();
    let mut buf = [0u8; 1500];
    loop {
        let now = std::time::Instant::now();
        if now >= deadline {
            break;
        }
        let rem = deadline.saturating_duration_since(now);
        let _ = udp.set_read_timeout(Some(rem.min(Duration::from_millis(250))));
        match udp.recv_from(&mut buf) {
            Ok((n, src)) => {
                if let Some(OfferParse::Offer { server_id: opt_sid }) =
                    buf.get(..n).map(|s| parse_offer_server_id(s, xid))
                {
                    let srv = opt_sid.or(match src {
                        SocketAddr::V4(v4) => Some(*v4.ip()),
                        SocketAddr::V6(_) => None,
                    });
                    if let Some(ip) = srv.filter(|a| !a.is_unspecified()) {
                        servers.insert(ip);
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(_) => break,
        }
    }

    Ok(ProbeReply {
        servers: servers.into_iter().collect(),
        probe_mac: format_mac(mac),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, UdpSocket};
    use std::path::Path;
    use std::time::Duration;

    use wrendns_config::{DhcpPoolConfig, SafeString};
    use wrendns_dhcp::types::BootMs;
    use wrendns_net::Neighbor;

    use super::*;
    use crate::dhcp::observe::{ObserveState, observe_neighbors, pool_defs};
    use crate::discovery::sources::{Ipv4Subnet, lease_observations, neighbour_observations};

    #[test]
    fn ops_905_check_now_port_68_in_use() {
        // Bind a UDP socket on loopback to simulate a host DHCP client holding port 68.
        let holder = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = holder.local_addr().unwrap().port();
        // Bind a separate sink to verify zero packets are sent when the bind fails.
        let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sink_port = sink.local_addr().unwrap().port();
        sink.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();

        let err = run_on(
            AdminPress { _priv: () },
            "node-a",
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, sink_port),
            Duration::from_millis(200),
        )
        .unwrap_err();
        assert!(
            err.contains("already in use"),
            "expected port-in-use error, got: {err}"
        );
        let mut buf = [0u8; 64];
        assert!(
            sink.recv_from(&mut buf).is_err(),
            "probe must send nothing when port is in use"
        );
    }

    #[test]
    fn ops_905_check_now_only_from_admin_route() {
        // REQ: OPS-905 (T51.3 AC14) — grep test over `crates/` proving that
        // `AdminPress::from_admin_route` and `ThreadMsg::CheckNow(` construction appear ONLY in
        // `crates/wrendns/src/api_backend.rs` (plus the definition/match/test files).
        fn walk(
            dir: &Path,
            root: &Path,
            from_admin: &mut Vec<String>,
            check_now: &mut Vec<String>,
        ) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    if p.file_name().is_some_and(|n| n == "target") {
                        continue;
                    }
                    walk(&p, root, from_admin, check_now);
                } else if p.extension().is_some_and(|e| e == "rs") {
                    let rel = p
                        .strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/");
                    // Exclude the definition file (probe.rs) and the thread receiver (thread.rs)
                    // and type declaration (dhcp/mod.rs) where appropriate.
                    let text = std::fs::read_to_string(&p).unwrap_or_default();
                    let code_part = text.split("#[cfg(test)]").next().unwrap_or(&text);
                    if rel != "wrendns/src/dhcp/probe.rs" && code_part.contains("from_admin_route(")
                    {
                        from_admin.push(rel.clone());
                    }
                    if rel != "wrendns/src/dhcp/mod.rs"
                        && rel != "wrendns/src/dhcp/thread.rs"
                        && code_part.contains("ThreadMsg::CheckNow(")
                    {
                        check_now.push(rel);
                    }
                }
            }
        }

        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let crates_dir = manifest.parent().unwrap();
        let mut from_admin_callers = Vec::new();
        let mut check_now_senders = Vec::new();

        walk(
            crates_dir,
            crates_dir,
            &mut from_admin_callers,
            &mut check_now_senders,
        );
        assert_eq!(
            from_admin_callers,
            vec!["wrendns/src/api_backend.rs"],
            "AdminPress::from_admin_route must be called ONLY in api_backend.rs"
        );
        assert_eq!(
            check_now_senders,
            vec!["wrendns/src/api_backend.rs"],
            "ThreadMsg::CheckNow must be constructed ONLY in api_backend.rs"
        );
    }

    /// REQ: OPS-905 (ADR-907, #544) - a second name takes nothing away from the first.
    #[test]
    fn ops_905_every_registered_probe_mac_stays_known() {
        for name in ["probe-one", "probe-two", "probe-one"] {
            register_probe_mac(name);
        }
        assert!(is_probe_mac(probe_mac("probe-one")) && is_probe_mac(probe_mac("probe-two")));
        assert!(!is_probe_mac(probe_mac("probe-three")));
    }

    #[test]
    fn adr_907_probe_mac_no_dhcp_conflict() {
        let mac = probe_mac("node-a");
        assert_eq!(mac[0] & 0x03, 0x02, "locally administered unicast MAC");
        register_probe_mac("node-a");

        let pools = pool_defs(&wrendns_config::DhcpConfig {
            enabled: true,
            eligible_nodes: Vec::new(),
            pool: vec![DhcpPoolConfig {
                name: SafeString::new("lan").unwrap(),
                network: SafeString::new("192.0.2.0/24").unwrap(),
                range_start: Ipv4Addr::new(192, 0, 2, 100),
                range_end: Ipv4Addr::new(192, 0, 2, 200),
                router: Some(Ipv4Addr::new(192, 0, 2, 1)),
                dns: Vec::new(),
                domain: None,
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
            }],
            reservation: Vec::new(),
            v6: wrendns_config::DhcpV6Config::default(),
        });
        let mut ifnames = HashMap::new();
        ifnames.insert(2u32, "eth0".to_owned());
        let mut state = ObserveState::default();
        let active = BTreeMap::new();

        let neigh = vec![Neighbor {
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 150)),
            mac,
            ifindex: 2,
            state: 0x02,
        }];
        let out = observe_neighbors(
            &neigh,
            &ifnames,
            &pools,
            &active,
            &mut state,
            BootMs::new(10_000),
            0,
        );
        assert!(out.is_empty(), "probe MAC must record no conflict");
        assert_eq!(state.conflicts_for("lan"), 0);
    }

    #[test]
    fn adr_907_probe_mac_ignored_by_inventory_and_leases() {
        let mac = probe_mac("node-a");
        let mac_str = format_mac(mac);
        register_probe_mac("node-a");

        // 1. Neighbour table observation must skip probe MAC.
        let mut ifnames = HashMap::new();
        ifnames.insert(2u32, "eth0".to_owned());
        let subnets = vec![Ipv4Subnet::parse("192.0.2.0/24").unwrap()];
        let neigh = vec![Neighbor {
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 150)),
            mac,
            ifindex: 2,
            state: 0x02,
        }];
        let obs = neighbour_observations(&neigh, &ifnames, &subnets, 1000);
        assert!(obs.is_empty(), "probe MAC must not enter inventory");

        // 2. Router lease view must skip probe MAC (simulating UniFi lease fixture containing it).
        let mut leases = crate::devices::Leases::new();
        leases.insert(
            Ipv4Addr::new(192, 0, 2, 150),
            crate::devices::Lease {
                mac: mac_str.clone(),
                ip: Ipv4Addr::new(192, 0, 2, 150),
                hostname: Some("probe-host".to_owned()),
                expires: 0,
                router: Some("udm".to_owned()),
                offline: false,
                ipv6: Vec::new(),
            },
        );
        let lobs = lease_observations(&leases, crate::discovery::inventory::Source::Router, 1000);
        assert!(lobs.is_empty(), "probe MAC lease must not enter inventory");

        // 3. Router rebuild filter also skips probe MAC.
        assert!(is_probe_mac_str(&mac_str));
        assert!(is_probe_mac_str(&mac_str.to_ascii_uppercase()));
    }

    #[test]
    fn ops_008_release_resets_and_naks_next_renewal() {
        use wrendns_dhcp::rules::r#gen;
        use wrendns_dhcp::rules::lease::{
            ClientRequest, LeaseBook, LeaseDecision, LeaseEffect, RequestKind, admin_reset,
            handle_request,
        };
        use wrendns_dhcp::rules::listen::ListenState;
        use wrendns_dhcp::rules::node::{NodeState, Quantities};
        use wrendns_dhcp::rules::pick::PoolDef;
        use wrendns_dhcp::rules::wait::WaitBook;
        use wrendns_dhcp::types::{
            ClientKey, Gen, HOUR, LeaseRow, LeaseState, MIN, Stamp, WriteOrder,
        };

        let gen1 = Gen { owner: 1, id: 1 };
        let mut node = NodeState {
            node: 1,
            gens: r#gen::empty(1, 1),
            book: WaitBook::default(),
            quantities: Quantities {
                lease: HOUR,
                mclt: 15 * MIN,
                ..Default::default()
            },
            last_mark: BootMs::new(0),
            listen: ListenState::begin(BootMs::new(0), 10 * MIN),
            checked: true,
            startup_done: true,
        };

        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x42];
        let ip = Ipv4Addr::new(192, 0, 2, 110);
        let row = LeaseRow {
            addr: ip,
            client: Some(ClientKey::Mac(mac)),
            state: LeaseState::Active,
            e: BootMs::new(10 * HOUR),
            p: BootMs::new(10 * HOUR),
            mclt: 15 * MIN,
            lease: HOUR,
            conflict: None,
            h: 0,
            stamp: Stamp { g: gen1, n: 1 },
            ord: WriteOrder {
                epoch: 1,
                owner: 1,
                seq: 1,
                n: 1,
            },
        };
        let mut book = LeaseBook::from_loaded(vec![row], BTreeMap::new(), 0);
        let fx = admin_reset(&mut node, &mut book, ip, BootMs::new(20 * MIN));
        assert!(fx.iter().any(|e| matches!(
            e,
            LeaseEffect::CommitRow(r) if r.addr == ip && r.state == LeaseState::Reset
        )));

        let pool = PoolDef {
            name: "lan".to_owned(),
            network: Ipv4Addr::new(192, 0, 2, 0),
            prefix: 24,
            range_start: Ipv4Addr::new(192, 0, 2, 100),
            range_end: Ipv4Addr::new(192, 0, 2, 200),
            exclusions: Vec::new(),
            reservations: BTreeMap::new(),
            relay_agents: Vec::new(),
            lease_ms: HOUR,
            mclt_ms: 15 * MIN,
            t1_ms: None,
            t2_ms: None,
        };
        let renew = ClientRequest::Request {
            client: ClientKey::Mac(mac),
            kind: RequestKind::Renewing,
            ciaddr: Some(ip),
            requested: None,
            server_id: None,
            hostname: None,
        };
        let (decision, _) = handle_request(
            &mut node,
            &mut book,
            &pool,
            Ipv4Addr::new(192, 0, 2, 2),
            renew,
            BootMs::new(21 * MIN),
        );
        assert!(
            matches!(decision, LeaseDecision::Nak { .. }),
            "next renewal after RESET must get DHCPNAK, got: {decision:?}"
        );
    }

    #[test]
    fn ops_905_probe_parses_bootreply_dhcpoffer() {
        let xid = 0x55aa_1234u32;
        let server_ip = Ipv4Addr::new(192, 0, 2, 254);
        let mut offer = vec![0u8; 300];
        offer[0] = 2; // BOOTREPLY
        offer[1] = 1;
        offer[2] = 6;
        offer[4..8].copy_from_slice(&xid.to_be_bytes());
        offer[236..240].copy_from_slice(&MAGIC);
        // Option 53 = OFFER (2), Option 54 = server_ip, End
        offer[240..243].copy_from_slice(&[53, 1, 2]);
        offer[243..245].copy_from_slice(&[54, 4]);
        offer[245..249].copy_from_slice(&server_ip.octets());
        offer[249] = 255;

        assert_eq!(
            parse_offer_server_id(&offer, xid),
            OfferParse::Offer {
                server_id: Some(server_ip)
            }
        );
        assert_eq!(parse_offer_server_id(&offer, xid ^ 1), OfferParse::NotOffer);
        offer[0] = 1; // BOOTREQUEST must not count as an OFFER
        assert_eq!(parse_offer_server_id(&offer, xid), OfferParse::NotOffer);
    }
}
