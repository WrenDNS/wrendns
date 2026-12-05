// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-008, OPS-905, CLU-903, CLU-004 (T51.3 stage 2, ADR-1132) - the DHCPv4 listen-only
//! subsystem on its own OS thread.
//!
//! Safety: denies `clippy::indexing_slicing`, `clippy::unwrap_used` and `clippy::expect_used` on
//! non-test code (`docs/design/dhcp.md` section 7), because release builds use `panic = "abort"`.

#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(
    test,
    allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)
)]

pub(crate) mod cluster;
#[cfg(feature = "e2e")]
pub(crate) mod e2e_fixture;
pub(crate) mod metrics;
pub(crate) mod observe;
pub(crate) mod probe;
pub(crate) mod runtime;
pub(crate) mod serve;
pub(crate) mod socket;
pub(crate) mod thread;
pub(crate) mod writer;

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;

use tokio::sync::oneshot;
use wrendns_config::DhcpReservation;
use wrendns_dhcp::control::Command;
use wrendns_dhcp::types::{BootMs, ClientKey, LeaseRow};

/// Receiver resolved once a pending DHCP serving-record removal is acknowledged by every member.
pub(crate) type RemovalWaitRx = oneshot::Receiver<Result<(), String>>;

/// Reply channel for [`ThreadMsg::RequestMemberRemoval`].
pub(crate) type RemovalStartReply = oneshot::Sender<Result<Option<RemovalWaitRx>, String>>;

/// Messages delivered to the DHCP OS thread.
///
/// `CheckNow` carries [`probe::AdminPress`] beside the rules' [`Command`], so no holder of a
/// `Command` can trigger an active DISCOVER probe (T51.3 AC14).
#[allow(dead_code)] // CheckNow is sent from the admin probe route in stage 3 (S3-J)
#[derive(Debug)]
pub(crate) enum ThreadMsg {
    /// A control command from the runtime or a guarded admin action.
    Command(Command),
    /// An administrator-triggered "Check now" probe.
    CheckNow(
        probe::AdminPress,
        oneshot::Sender<Result<probe::ProbeReply, String>>,
    ),
    /// REQ: CLU-903 (T51.6 AC3) — ADR-155 member removal asks the DHCP thread to remove `node_id`
    /// from the serving set first and wait for its acknowledgement.
    RequestMemberRemoval {
        node_id: String,
        reply: RemovalStartReply,
    },
    /// REQ: CLU-903 (T51.6 AC3; ADR-1132 point 14) — guarded removal-by-statement action.
    RemoveByStatement {
        node_id: String,
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// REQ: CLU-903 (T51.6; rule 2) — guarded switch-on of a new serving record.
    NewRecord {
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// Test-only hook to commit a lease row onto the DHCP thread's SQLite store and replicate it
    /// while cluster UDP serving stays refused until T51.7 (proves AC1/AC2/AC3 end-to-end).
    #[cfg(test)]
    CommitSyntheticLease {
        row: LeaseRow,
        hostname: Option<String>,
        reply: oneshot::Sender<Result<(), String>>,
    },
}

/// Reads the node's monotonic boot clock (`CLOCK_BOOTTIME` on Linux/Unix) in milliseconds.
///
/// REQ: CLU-903 (rule 7) - every stored DHCP deadline is on this clock so wall-clock jumps never
/// shorten a lease or wait.
pub(crate) fn boot_now() -> BootMs {
    #[cfg(target_os = "linux")]
    #[allow(clippy::useless_conversion)]
    // tv_sec/tv_nsec are i32 on 32-bit targets and i64 on 64-bit
    {
        let ts = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
        let ms = i64::from(ts.tv_sec)
            .saturating_mul(1000)
            .saturating_add(i64::from(ts.tv_nsec) / 1_000_000);
        BootMs::new(ms)
    }
    #[cfg(not(target_os = "linux"))]
    {
        static ORIGIN: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        let elapsed = ORIGIN.get_or_init(std::time::Instant::now).elapsed();
        BootMs::new(i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX))
    }
}

/// Extracts a 6-byte Ethernet MAC from a [`ClientKey`]: either a bare hardware address or a
/// standard RFC 2132 option 61 Ethernet client identifier (`[0x01, m0..m5]`).
pub(crate) fn client_key_mac(key: &ClientKey) -> Option<[u8; 6]> {
    match key {
        ClientKey::Mac(m) => Some(*m),
        ClientKey::Id(bytes) => match bytes.as_slice() {
            [1, b0, b1, b2, b3, b4, b5] => Some([*b0, *b1, *b2, *b3, *b4, *b5]),
            _ => None,
        },
    }
}

/// Formats a 6-byte Ethernet MAC as lowercase `aa:bb:cc:dd:ee:ff`.
pub(crate) fn format_mac(mac: [u8; 6]) -> String {
    probe::format_mac(mac)
}

/// Formats a [`ClientKey`] for API display and reservation matching: Ethernet option 61 normalizes
/// to the 6-byte MAC; any non-Ethernet client identifier renders as colon-separated hex bytes.
pub(crate) fn client_key_text(key: &ClientKey) -> String {
    if let Some(m) = client_key_mac(key) {
        return format_mac(m);
    }
    match key {
        ClientKey::Mac(m) => format_mac(*m),
        ClientKey::Id(bytes) => bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
    }
}

/// REQ: OPS-008, DNS-023, DSC-918, ADR-102 (T51.5) — projects active own DHCPv4 leases into the
/// shared [`crate::devices::Leases`] view consumed off the query path by `device_dns`, `discovery`,
/// `cmdb`, and `api_backend`.
///
/// Privacy levels (`docs/design/dhcp.md` §9.1):
/// - Levels 0 and 1: active non-probe leases with MAC, IP, hostname (reservation override if set,
///   else client option 12), expiry, and serving node name. Views and feeds hash names at level 1.
/// - Level 2 and above: returns an empty table (no host name, no lease name in DNS, no inventory
///   or observation feed source).
pub(crate) fn active_devices_leases(
    rows: &[LeaseRow],
    names: &BTreeMap<Ipv4Addr, String>,
    reservations: &[DhcpReservation],
    node_name: &str,
    privacy_level: u8,
    now: BootMs,
    unix_now: u64,
) -> (crate::devices::Leases, Option<BootMs>) {
    if privacy_level >= 2 {
        return (HashMap::new(), None);
    }
    let mut res_by_mac: HashMap<String, &str> = HashMap::new();
    let mut res_by_ip: HashMap<Ipv4Addr, &str> = HashMap::new();
    for r in reservations {
        if let Some(h) = r.hostname.as_ref() {
            res_by_mac.insert(r.name(), h.as_str());
            res_by_ip.insert(r.ip, h.as_str());
        }
    }
    let mut out = HashMap::new();
    let mut next_expiry: Option<BootMs> = None;
    for row in rows {
        if !row.is_active(now) {
            continue;
        }
        next_expiry = Some(match next_expiry {
            Some(prev) => prev.min(row.e),
            None => row.e,
        });
        let mac_bytes = row.client.as_ref().and_then(client_key_mac);
        if mac_bytes.is_some_and(probe::is_probe_mac) {
            continue;
        }
        let mac = mac_bytes.map(format_mac).unwrap_or_default();
        let hostname = (!mac.is_empty())
            .then(|| res_by_mac.get(&mac).copied())
            .flatten()
            .or_else(|| res_by_ip.get(&row.addr).copied())
            .map(str::to_owned)
            .or_else(|| names.get(&row.addr).cloned());
        let rem_secs = u64::try_from(row.e.since(now).max(0) / 1000).unwrap_or(0);
        out.insert(
            row.addr,
            crate::devices::Lease {
                mac,
                ip: row.addr,
                hostname,
                expires: unix_now.saturating_add(rem_secs),
                router: Some(node_name.to_owned()),
                offline: false,
                ipv6: Vec::new(),
            },
        );
    }
    (out, next_expiry)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::Duration;

    use wrendns_config::{Config, DhcpConfig, DhcpPoolConfig, SafeString};
    use wrendns_dhcp::control::Command;
    use wrendns_dhcp::status::{HeldBack, PoolState};
    use wrendns_dhcp::types::{BootMs, ClientKey, LeaseRow, LeaseState, Stamp, WriteOrder};
    use wrendns_dhcp::wire::{MAGIC, MessageType, Packet, parse};
    use wrendns_net::Neighbor;

    use crate::discovery::runtime::Own;

    use super::metrics;
    use super::observe::{
        ObserveState, observe_dns_clients, observe_neighbors, observe_packet, pool_defs,
    };
    use super::runtime::Runtime;
    use super::socket::ListenSocket;
    use super::thread::{Feeds, open_and_start};

    /// Serializes tests that publish into the process-wide `dhcp_handle()`.
    pub(super) fn dhcp_handle_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn sample_cfg(enabled: bool) -> Config {
        Config {
            dhcp: DhcpConfig {
                enabled,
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
                }],
                reservation: Vec::new(),
            },
            ..Default::default()
        }
    }

    fn standalone_own() -> Own {
        Own {
            node_id: "node-a".to_owned(),
            name: "node-a".to_owned(),
            primary: true,
            ephemeral: false,
            witness: false,
        }
    }

    fn test_feeds(bind_addr: SocketAddrV4) -> Feeds {
        Feeds {
            dns_clients: Arc::new(|_| Vec::new()),
            router_networks: Arc::new(|| (Vec::new(), false)),
            cluster: None,
            unifi_routers: Vec::new(),
            own_ips: Arc::new(|| vec![Ipv4Addr::new(192, 0, 2, 2)]),
            bind_addr,
            lease_sink: None,
            lease_notify: None,
        }
    }

    fn make_packet(
        msg_type: MessageType,
        mac: [u8; 6],
        ciaddr: Ipv4Addr,
        requested: Option<Ipv4Addr>,
        server_id: Option<Ipv4Addr>,
    ) -> Packet {
        let mut hw = [0u8; 16];
        hw[..6].copy_from_slice(&mac);
        Packet {
            xid: 0x1122_3344,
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
            hostname: None,
            param_list: Vec::new(),
            max_size: None,
        }
    }

    fn build_raw_selecting(mac: [u8; 6], req_ip: Ipv4Addr, server_id: Ipv4Addr) -> Vec<u8> {
        let mut buf = vec![0u8; 240];
        buf[0] = 1; // BOOTREQUEST
        buf[1] = 1; // Ethernet
        buf[2] = 6; // hlen
        buf[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        buf[28..34].copy_from_slice(&mac);
        buf[236..240].copy_from_slice(&MAGIC);
        // Option 53 = REQUEST (3)
        buf.extend_from_slice(&[53, 1, 3]);
        // Option 50 = requested IP
        buf.extend_from_slice(&[50, 4]);
        buf.extend_from_slice(&req_ip.octets());
        // Option 54 = server identifier
        buf.extend_from_slice(&[54, 4]);
        buf.extend_from_slice(&server_id.octets());
        // End option
        buf.push(255);
        buf
    }

    /// REQ: OPS-008 - with `[dhcp] enabled = false`, no thread starts and no socket opens.
    #[test]
    fn ops_008_dhcp_off_starts_no_thread() {
        let dir = tempfile::tempdir().unwrap();
        let rt = Runtime::default();
        let cfg = sample_cfg(false);
        let generation = rt.next_generation();
        rt.reconcile(
            generation,
            &cfg,
            dir.path(),
            &standalone_own(),
            test_feeds(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        );
        assert!(!rt.is_running());
        assert!(!dir.path().join("dhcp.db").exists());
    }

    /// REQ: OPS-905 - `ListenSocket` exposes no transmit method, and no non-test source file in
    /// `crates/wrendns/src/dhcp/` outside `probe.rs` calls raw UDP transmit functions directly
    /// (serving sends go exclusively through `DhcpSocket::send_reply` -> `wrendns_net::send_v4_pktinfo`).
    #[test]
    fn ops_905_listen_only_sends_nothing() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/dhcp");
        let socket_src = std::fs::read_to_string(dir.join("socket.rs")).unwrap();
        let listen_impl = socket_src
            .split("impl ListenSocket {")
            .nth(1)
            .and_then(|s| s.split("/// Serving DHCPv4 UDP socket").next())
            .unwrap_or("");
        let listen_code: String = listen_impl
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !listen_code.contains("send"),
            "ListenSocket must not expose any send call or method"
        );

        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs")
                || path.file_name().and_then(|n| n.to_str()) == Some("probe.rs")
            {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let prod = text.split("#[cfg(test)]").next().unwrap_or("");
            for forbidden in ["send_to(", "try_send_to(", "sendmsg(", "sendto("] {
                assert!(
                    !prod.contains(forbidden),
                    "{} must not call {forbidden} directly",
                    path.display()
                );
            }
        }
    }

    /// REQ: OPS-905 - a SELECTING REQUEST naming a foreign server is recorded in observations,
    /// status, and the `wrendns_dhcp_other_server_seen` metric.
    #[test]
    fn ops_905_other_server_seen_in_selecting() {
        let cfg = sample_cfg(true);
        let pools = pool_defs(&cfg.dhcp);
        let raw = build_raw_selecting(
            [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            Ipv4Addr::new(192, 0, 2, 105),
            Ipv4Addr::new(192, 0, 2, 254),
        );
        let pkt = parse(&raw).unwrap();
        let mut obs = ObserveState::default();
        let now = BootMs::new(10_000);
        let store_obs = observe_packet(
            &pkt,
            &[Ipv4Addr::new(192, 0, 2, 2)],
            &pools,
            &mut obs,
            now,
            0,
        );
        assert!(store_obs.iter().any(|o| o.kind == "other_server"));
        let servers = obs.servers_for("lan");
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].addr, Ipv4Addr::new(192, 0, 2, 254));
        assert_eq!(obs.snapshot().servers_seen.len(), 1);

        // Repeated sightings within 60 s increment the in-memory count without emitting duplicate
        // store observations (prevents fsync/table DoS under DHCP packet floods, CLU-004).
        let repeat_obs = observe_packet(
            &pkt,
            &[Ipv4Addr::new(192, 0, 2, 2)],
            &pools,
            &mut obs,
            now.plus(500),
            0,
        );
        assert_eq!(repeat_obs.len(), 0);
        assert_eq!(obs.snapshot().servers_seen[0].count, 2);

        // After the 60 s cooldown, a new audit observation row is emitted.
        let later_obs = observe_packet(
            &pkt,
            &[Ipv4Addr::new(192, 0, 2, 2)],
            &pools,
            &mut obs,
            now.plus(65_000),
            0,
        );
        assert!(later_obs.iter().any(|o| o.kind == "other_server"));
        assert_eq!(obs.snapshot().servers_seen[0].count, 3);
    }

    /// REQ: OPS-905 - a neighbour-table entry for an unleased pool IP is recorded as a conflict
    /// observation; entries on container interfaces or matching the active holder are skipped.
    #[test]
    fn ops_905_conflict_from_neighbour_table_recorded() {
        let cfg = sample_cfg(true);
        let pools = pool_defs(&cfg.dhcp);
        let mut ifnames = HashMap::new();
        ifnames.insert(2, "eth0".to_owned());
        ifnames.insert(3, "docker0".to_owned());
        let mut active = BTreeMap::new();
        active.insert(
            Ipv4Addr::new(192, 0, 2, 101),
            ClientKey::Mac([0x02, 0, 0, 0, 0, 0x11]),
        );

        let neigh = vec![
            // Conflict: inside pool on eth0, no active lease.
            Neighbor {
                ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 102)),
                mac: [0x02, 0, 0, 0, 0, 0x22],
                ifindex: 2,
                state: 0x02, // REACHABLE
            },
            // Not a conflict: matches active holder.
            Neighbor {
                ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 101)),
                mac: [0x02, 0, 0, 0, 0, 0x11],
                ifindex: 2,
                state: 0x02,
            },
            // Ignored: container interface.
            Neighbor {
                ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 103)),
                mac: [0x02, 0, 0, 0, 0, 0x33],
                ifindex: 3,
                state: 0x02,
            },
        ];

        let mut obs = ObserveState::default();
        let store_obs = observe_neighbors(
            &neigh,
            &ifnames,
            &pools,
            &active,
            &mut obs,
            BootMs::new(5_000),
            0,
        );
        assert_eq!(store_obs.len(), 1);
        assert_eq!(store_obs[0].kind, "conflict_neighbour");
        assert_eq!(obs.conflicts_for("lan"), 1);
        assert_eq!(
            obs.snapshot().conflicts[0].ip,
            Ipv4Addr::new(192, 0, 2, 102)
        );
    }

    /// REQ: OPS-905 - a DECLINE is recorded as a conflict observation; no lease row changes in
    /// stage 2.
    #[test]
    fn ops_905_decline_recorded_as_observation() {
        let cfg = sample_cfg(true);
        let pools = pool_defs(&cfg.dhcp);
        let pkt = make_packet(
            MessageType::Decline,
            [0x02, 0, 0, 0, 0, 0x44],
            Ipv4Addr::UNSPECIFIED,
            Some(Ipv4Addr::new(192, 0, 2, 110)),
            Some(Ipv4Addr::new(192, 0, 2, 2)),
        );
        let mut obs = ObserveState::default();
        let store_obs = observe_packet(
            &pkt,
            &[Ipv4Addr::new(192, 0, 2, 2)],
            &pools,
            &mut obs,
            BootMs::new(9_000),
            0,
        );
        assert_eq!(store_obs.len(), 1);
        assert_eq!(store_obs[0].kind, "decline");
        assert_eq!(obs.conflicts_for("lan"), 1);
        assert_eq!(obs.snapshot().conflicts[0].source, "decline");
        assert_eq!(
            obs.snapshot().conflicts[0].ip,
            Ipv4Addr::new(192, 0, 2, 110)
        );
    }

    /// REQ: OPS-905, ADR-102 - DNS client addresses are read ONLY at privacy levels 0 and 1.
    #[test]
    fn ops_905_dns_clients_only_at_levels_0_and_1() {
        let cfg = sample_cfg(true);
        let pools = pool_defs(&cfg.dhcp);
        let active = BTreeMap::new();
        let ip_mapped = Ipv4Addr::new(192, 0, 2, 120).to_ipv6_mapped().octets();

        for level in [0u8, 1u8] {
            let calls = AtomicUsize::new(0);
            let mut obs = ObserveState::default();
            let store_obs = observe_dns_clients(
                level,
                &|| {
                    calls.fetch_add(1, Ordering::Relaxed);
                    vec![(ip_mapped, 5)]
                },
                &pools,
                &active,
                &mut obs,
                BootMs::new(1_000),
            );
            assert_eq!(calls.load(Ordering::Relaxed), 1, "level {level} must read");
            assert_eq!(store_obs.len(), 1);
            assert_eq!(obs.conflicts_for("lan"), 1);
        }

        for level in [2u8, 3u8] {
            let calls = AtomicUsize::new(0);
            let mut obs = ObserveState::default();
            let store_obs = observe_dns_clients(
                level,
                &|| {
                    calls.fetch_add(1, Ordering::Relaxed);
                    vec![(ip_mapped, 5)]
                },
                &pools,
                &active,
                &mut obs,
                BootMs::new(1_000),
            );
            assert_eq!(
                calls.load(Ordering::Relaxed),
                0,
                "level {level} must never call DNS client reader"
            );
            assert_eq!(store_obs.len(), 0);
            assert_eq!(obs.conflicts_for("lan"), 0);
        }
    }

    /// Serializes DHCP runtime tests that publish to the process-wide `dhcp_handle()`.
    /// REQ: CLU-004 - DHCP store commits run on the dedicated `wrendns-dhcp` OS thread, off the
    /// caller / DNS runtime.
    #[test]
    fn clu_004_dhcp_commit_off_dns_runtime() {
        let _guard = dhcp_handle_lock();
        let dir = tempfile::tempdir().unwrap();
        let rt = Runtime::default();
        let cfg = sample_cfg(true);
        let ip_mapped = Ipv4Addr::new(192, 0, 2, 130).to_ipv6_mapped().octets();
        let feeds = Feeds {
            dns_clients: Arc::new(move |_| vec![(ip_mapped, 3)]),
            router_networks: Arc::new(|| (Vec::new(), false)),
            cluster: None,
            unifi_routers: Vec::new(),
            own_ips: Arc::new(|| vec![Ipv4Addr::new(192, 0, 2, 2)]),
            bind_addr: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
            lease_sink: None,
            lease_notify: None,
        };
        let generation = rt.next_generation();
        rt.reconcile(generation, &cfg, dir.path(), &standalone_own(), feeds);
        assert!(rt.is_running());

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while rt.last_commit_thread().is_none() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(rt.last_commit_thread().as_deref(), Some("wrendns-dhcp"));
        rt.stop();
        assert!(!rt.is_running());
    }

    /// REQ: OPS-008 - a bind failure on the DHCP port leaves the node off for DHCP, shows in
    /// status/observations, and never crashes DNS.
    #[test]
    fn ops_008_bind_failure_leaves_dns_up() {
        let _guard = dhcp_handle_lock();
        let holder = std::net::UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let occupied = match holder.local_addr().unwrap() {
            std::net::SocketAddr::V4(v4) => v4,
            std::net::SocketAddr::V6(_) => panic!("expected v4"),
        };

        let dir = tempfile::tempdir().unwrap();
        let rt = Runtime::default();
        let cfg = sample_cfg(true);
        let generation = rt.next_generation();
        rt.reconcile(
            generation,
            &cfg,
            dir.path(),
            &standalone_own(),
            test_feeds(occupied),
        );

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while (rt.observations().bind_error.is_none()
            || crate::api_backend::dhcp_handle()
                .status()
                .pool("lan")
                .is_none())
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            rt.observations().bind_error.is_some(),
            "bind failure must be reported in observations"
        );
        let status = crate::api_backend::dhcp_handle().status();
        assert_eq!(status.pool("lan").map(|p| p.state), Some(PoolState::Off));
        rt.stop();
        drop(holder);
    }

    /// REQ: OPS-008 - `ListenSocket::bind` sets neither `SO_REUSEADDR` nor `SO_REUSEPORT`, so
    /// binding a port already held by another socket fails with `AddrInUse`.
    #[test]
    fn ops_008_port_67_in_use_no_reuse_option() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let first = ListenSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
            let addr = first.local_addr().unwrap();
            let second = ListenSocket::bind(addr);
            let err = second.expect_err("second bind on occupied port must fail");
            assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
            drop(first);
        });
    }

    /// REQ: OPS-905 - `Command::SetServing` re-checks the pure switch-on guard inside the DHCP
    /// thread: when a foreign server was observed, the pool stays `ListenOnly`, sets
    /// `HeldBack::OtherServerSeen` and `wrendns_dhcp_serving_held_back = 1`, and sends nothing.
    #[test]
    fn ops_905_set_serving_rechecks_guard_foreign_server_stays_listen_only() {
        let _guard = dhcp_handle_lock();
        let dir = tempfile::tempdir().unwrap();
        let rt = Runtime::default();
        let cfg = sample_cfg(true);
        let generation = rt.next_generation();
        rt.reconcile(
            generation,
            &cfg,
            dir.path(),
            &standalone_own(),
            test_feeds(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        );

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while rt.bound_port() == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let port = rt.bound_port();
        assert_ne!(port, 0, "DHCP thread must bind its loopback test socket");

        // Send a SELECTING packet naming foreign server 192.0.2.254.
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let raw = build_raw_selecting(
            [0x02, 0x00, 0x00, 0x00, 0x00, 0x77],
            Ipv4Addr::new(192, 0, 2, 115),
            Ipv4Addr::new(192, 0, 2, 254),
        );
        sender
            .send_to(&raw, SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
            .unwrap();

        while rt.observations().servers_seen.is_empty() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(rt.observations().servers_seen.len(), 1);

        // Request serving via Command::SetServing — thread-side guard must refuse and stay listen-only.
        assert!(rt.send_command(Command::SetServing {
            pool: "lan".to_owned(),
            on: true,
        }));
        let wait_until = std::time::Instant::now() + Duration::from_secs(5);
        while !metrics::is_serving_held_back("lan") && std::time::Instant::now() < wait_until {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            metrics::is_serving_held_back("lan"),
            "wrendns_dhcp_serving_held_back must be 1 when guard re-check refuses"
        );
        let status = crate::api_backend::dhcp_handle().status();
        let lan = status.pool("lan").expect("lan pool present");
        assert_eq!(lan.state, PoolState::ListenOnly);
        assert_eq!(lan.held_back, Some(HeldBack::OtherServerSeen));

        // Verify nothing was sent back to the client socket.
        sender
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut rx = [0u8; 512];
        assert!(
            sender.recv_from(&mut rx).is_err(),
            "held-back pool must remain silent on the wire"
        );

        rt.stop();
        assert!(!metrics::is_serving_held_back("lan"));
    }

    /// REQ: CLU-903 (AC4) - all lease and wait deadlines live on `CLOCK_BOOTTIME` (`BootMs`), so
    /// a wall-clock jump does not shorten leases, and a reboot resetting the boot clock below the
    /// persisted mark triggers `rewrite_boot_clock` preserving remaining lease lifetime.
    #[test]
    fn clu_903_wall_clock_step_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = sample_cfg(true);
        let paths = wrendns_store::dhcp::DhcpPaths::in_dir(dir.path());
        paths.marker_file().write().unwrap();

        // Boot 1 at boot clock = 1_000_000 ms (1000 s): persist an active lease expiring in 900 s.
        let t_boot1 = BootMs::new(1_000_000);
        let mut opened1 = open_and_start(dir.path(), &cfg.dhcp, 0, t_boot1);
        let lease_remaining_ms = 900_000;
        let row = LeaseRow {
            addr: Ipv4Addr::new(192, 0, 2, 108),
            client: Some(ClientKey::Mac([0x02, 0, 0, 0, 0, 0x88])),
            state: LeaseState::Active,
            e: t_boot1.plus(lease_remaining_ms),
            p: t_boot1.plus(lease_remaining_ms + 3_600_000),
            mclt: 900_000,
            lease: 86_400_000,
            conflict: None,
            h: 0,
            stamp: Stamp {
                g: opened1.node_state.gens.cur,
                n: 1,
            },
            ord: WriteOrder {
                epoch: 1,
                owner: 0,
                seq: 1,
                n: 1,
            },
        };
        if let Some(rec) = opened1.record.as_mut() {
            rec.heads.insert(row.stamp.g, 1);
        }
        let batch = wrendns_store::dhcp::Batch {
            rows: vec![row],
            ..Default::default()
        };
        let record_file = paths.record_file();
        let rw = opened1
            .record
            .as_ref()
            .map(|r| wrendns_store::dhcp::RecordWrite {
                file: &record_file,
                record: r,
                now: t_boot1,
            });
        opened1.store.as_mut().unwrap().commit(&batch, rw).unwrap();
        opened1
            .store
            .as_mut()
            .unwrap()
            .write_mark(
                t_boot1,
                Some(&paths.record_file()),
                Some(&paths.settle_file()),
            )
            .unwrap();
        drop(opened1);

        // Boot 2 after a simulated reboot where boot clock restarted at 5_000 ms (5 s).
        // `open_and_start` must rewrite every stored boot-clock deadline onto the new boot clock
        // so the lease still has its full 900 s remaining (never expired by wall/boot step).
        let t_boot2 = BootMs::new(5_000);
        let opened2 = open_and_start(dir.path(), &cfg.dhcp, 0, t_boot2);
        let loaded_row = opened2
            .rows
            .iter()
            .find(|r| r.addr == Ipv4Addr::new(192, 0, 2, 108))
            .expect("lease row survives boot-clock rewrite");
        assert!(loaded_row.is_active(t_boot2));
        assert_eq!(
            loaded_row.e.since(t_boot2),
            lease_remaining_ms,
            "remaining lease duration must be preserved exactly across boot-clock rewrite"
        );
    }

    /// REQ: OPS-008, DNS-023, ADR-102 (T51.5 AC2, AC3) — `active_devices_leases` projects active
    /// non-probe leases (both bare MAC and Ethernet Option 61), applies reservation hostname
    /// overrides, excludes expired/released/probe leases, tracks earliest expiry, and returns
    /// empty at privacy level 2+.
    #[test]
    fn ops_008_active_devices_leases_privacy_probe_and_reservation_override() {
        let now = BootMs::new(100_000);
        let unix_now = 1_800_000_000u64;
        super::probe::set_active_probe_mac("t515-probe-node");
        let p_mac = super::probe::probe_mac("t515-probe-node");

        let mk_row = |ip: [u8; 4], client: ClientKey, state: LeaseState, e_ms: i64| LeaseRow {
            addr: Ipv4Addr::from(ip),
            client: Some(client),
            state,
            e: BootMs::new(e_ms),
            p: BootMs::new(e_ms + 60_000),
            mclt: 900_000,
            lease: 3_600_000,
            conflict: None,
            h: 0,
            stamp: Stamp {
                g: wrendns_dhcp::types::Gen { owner: 0, id: 1 },
                n: 1,
            },
            ord: WriteOrder {
                epoch: 1,
                owner: 0,
                seq: 1,
                n: 1,
            },
        };
        let rows = vec![
            // Active bare MAC, client option 12 hostname.
            mk_row(
                [192, 0, 2, 100],
                ClientKey::Mac([0x02, 0, 0, 0, 0, 0x10]),
                LeaseState::Active,
                200_000,
            ),
            // Active Ethernet Option 61 (`[1, mac...]`), overridden by reservation hostname.
            mk_row(
                [192, 0, 2, 101],
                ClientKey::Id(vec![1, 0x02, 0, 0, 0, 0, 0x11]),
                LeaseState::Active,
                150_000,
            ),
            // Expired lease: must be excluded.
            mk_row(
                [192, 0, 2, 102],
                ClientKey::Mac([0x02, 0, 0, 0, 0, 0x12]),
                LeaseState::Active,
                99_000,
            ),
            // Released lease: must be excluded.
            mk_row(
                [192, 0, 2, 103],
                ClientKey::Mac([0x02, 0, 0, 0, 0, 0x13]),
                LeaseState::Released,
                250_000,
            ),
            // Probe MAC: must be excluded.
            mk_row(
                [192, 0, 2, 104],
                ClientKey::Mac(p_mac),
                LeaseState::Active,
                250_000,
            ),
        ];
        let mut names = BTreeMap::new();
        names.insert(Ipv4Addr::new(192, 0, 2, 100), "laptop".to_owned());
        names.insert(Ipv4Addr::new(192, 0, 2, 101), "client-sent".to_owned());
        names.insert(Ipv4Addr::new(192, 0, 2, 102), "expired-box".to_owned());
        names.insert(Ipv4Addr::new(192, 0, 2, 104), "probe".to_owned());

        let reservations = vec![wrendns_config::DhcpReservation {
            mac: SafeString::new("02:00:00:00:00:11").unwrap(),
            ip: Ipv4Addr::new(192, 0, 2, 101),
            hostname: Some(SafeString::new("nas-reserved").unwrap()),
            client: None,
            note: None,
        }];

        let (active0, next0) =
            super::active_devices_leases(&rows, &names, &reservations, "node-a", 0, now, unix_now);
        assert_eq!(active0.len(), 2);
        assert_eq!(next0, Some(BootMs::new(150_000)));
        let l0 = &active0[&Ipv4Addr::new(192, 0, 2, 100)];
        assert_eq!(l0.mac, "02:00:00:00:00:10");
        assert_eq!(l0.hostname.as_deref(), Some("laptop"));
        assert_eq!(l0.router.as_deref(), Some("node-a"));
        assert_eq!(l0.expires, unix_now + 100);
        let l1 = &active0[&Ipv4Addr::new(192, 0, 2, 101)];
        assert_eq!(l1.mac, "02:00:00:00:00:11");
        assert_eq!(
            l1.hostname.as_deref(),
            Some("nas-reserved"),
            "reservation hostname overrides client option 12"
        );

        // Level 1 still populates DNS/inventory/feed source (views and feeds hash at display).
        let (active1, _) =
            super::active_devices_leases(&rows, &names, &reservations, "node-a", 1, now, unix_now);
        assert_eq!(active1.len(), 2);

        // Level 2+: empty table (no lease names in DNS, inventory, or feed).
        let (active2, next2) =
            super::active_devices_leases(&rows, &names, &reservations, "node-a", 2, now, unix_now);
        assert!(active2.is_empty());
        assert_eq!(next2, None);
    }
}
