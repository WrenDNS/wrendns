// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918, DSC-004, DSC-015 (T38.10; ADR-1131 points 1-3; design
//! `docs/design/network-topology.md` sections 2.2, 2.5, and 4.2) — bounded topology facts
//! collected on the node from SNMP and UniFi reads while discovery and `[cmdb_feed] enabled` are
//! both on. Nothing here does I/O, reads a clock, or builds a graph; the companion builds the
//! graph from the observation feed.

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

use super::inventory::sanitize;
use super::sources::parse_mac;

/// Maximum infrastructure devices carried in topology facts (design section 2.2).
pub(crate) const TOPOLOGY_MAX_DEVICES: usize = 256;
/// Maximum active ports per infrastructure device (design section 2.2).
pub(crate) const TOPOLOGY_MAX_PORTS_PER_DEVICE: usize = 128;
/// Maximum active port records across topology facts (ADR-1131 point 2, design section 2.5).
pub(crate) const TOPOLOGY_MAX_PORTS: usize = 4_096;
/// Maximum LLDP neighbours per port (design section 2.2).
pub(crate) const TOPOLOGY_MAX_NEIGHBOURS_PER_PORT: usize = 4;
/// Maximum LLDP neighbours across topology facts (design section 2.2).
pub(crate) const TOPOLOGY_MAX_NEIGHBOURS: usize = 4_096;
/// Maximum listed MACs on a non-uplink port (<= 8 learned MACs).
pub(crate) const TOPOLOGY_MAX_CLIENT_MACS_PER_PORT: usize = 8;
/// Maximum matched infrastructure MACs kept on a port with > 8 learned MACs.
pub(crate) const TOPOLOGY_MAX_INFRA_MACS_PER_UPLINK_PORT: usize = 16;
/// Maximum port-MAC rows across all ports (design section 2.2).
pub(crate) const TOPOLOGY_MAX_PORT_MACS: usize = 8_192;
/// Maximum VLAN IDs kept per learned MAC on a port (matches observation `MAX_ATTR_LIST`).
pub(crate) const TOPOLOGY_MAX_VLANS_PER_MAC: usize = 16;
/// Maximum bytes for normalised topology names (`sys_name`, `chassis_name`, `if_name`).
pub(crate) const TOPO_NAME_MAX: usize = 64;

/// RFC 2863 `ifOperStatus` closed word list (design section 2.5).
pub(crate) const fn oper_word(code: u8) -> Option<&'static str> {
    match code {
        1 => Some("up"),
        2 => Some("down"),
        3 => Some("testing"),
        4 => Some("unknown"),
        5 => Some("dormant"),
        6 => Some("not_present"),
        7 => Some("lower_layer_down"),
        _ => None,
    }
}

/// Normalises a topology name (`sysName`, `chassis_name`, `ifName`, UniFi device name):
/// sanitised, trimmed, and ASCII lower-cased so level-1 hashing matches across sources
/// (ADR-1131 point 3, design section 2.3 item 3).
pub(crate) fn norm_topo_name(raw: &str) -> Option<String> {
    let clean = sanitize(raw, TOPO_NAME_MAX);
    let trimmed = clean.trim().to_ascii_lowercase();
    (!trimmed.is_empty()).then_some(trimmed)
}

/// Formats a 6-byte MAC as lowercase colon-separated hex.
pub(crate) fn fmt_mac(m: [u8; 6]) -> String {
    let [b0, b1, b2, b3, b4, b5] = m;
    format!("{b0:02x}:{b1:02x}:{b2:02x}:{b3:02x}:{b4:02x}:{b5:02x}")
}

/// Normalises an LLDP remote port ID: MAC addresses and IP addresses keep their canonical form;
/// everything else is trimmed and ASCII lower-cased so level-1 hashing matches `if_name`.
pub(crate) fn norm_remote_port(raw: &str) -> Option<String> {
    let clean = sanitize(raw, TOPO_NAME_MAX);
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(m) = parse_mac(trimmed) {
        return Some(fmt_mac(m));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_canonical().to_string());
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Maps a UniFi radio identifier to the closed band word list (design section 2.5).
pub(crate) fn wifi_band(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ng" | "2g" | "2.4g" | "2.4ghz" => Some("2.4ghz"),
        "na" | "5g" | "5ghz" => Some("5ghz"),
        "6e" | "6g" | "6ghz" => Some("6ghz"),
        _ => None,
    }
}

/// Drops counted while capping [`TopologyFacts`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct TopologyDrops {
    pub(crate) devices: u32,
    pub(crate) ports: u32,
    pub(crate) neighbours: u32,
    pub(crate) port_macs: u32,
}

/// One infrastructure device's topology facts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DeviceFact {
    pub(crate) device_key: String,
    pub(crate) primary_mac: Option<[u8; 6]>,
    pub(crate) macs: Vec<[u8; 6]>,
    pub(crate) bssids: Vec<[u8; 6]>,
    pub(crate) addresses: Vec<IpAddr>,
    pub(crate) sys_name: Option<String>,
    pub(crate) model: Option<String>,
    pub(crate) role: Option<String>,
}

/// One learned MAC on a switch port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PortMacFact {
    pub(crate) mac: [u8; 6],
    pub(crate) vlans: Vec<u16>,
    pub(crate) randomised: bool,
    pub(crate) is_infra: bool,
}

/// One LLDP neighbour on a local port.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct NeighbourFact {
    pub(crate) mac: Option<[u8; 6]>,
    pub(crate) address: Option<IpAddr>,
    pub(crate) chassis_name: Option<String>,
    pub(crate) sys_name: Option<String>,
    pub(crate) remote_port: Option<String>,
    pub(crate) remote_port_subtype: Option<u8>,
    pub(crate) alias: Option<String>,
}

/// One active switch/router/AP port's topology facts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PortFact {
    pub(crate) device_key: String,
    /// Strictly `if<index>` (SNMP) or `port<idx>` (UniFi or bridge port without ifIndex).
    pub(crate) port_id: String,
    pub(crate) port_index: u32,
    pub(crate) if_index: Option<u32>,
    pub(crate) if_name: Option<String>,
    pub(crate) alias: Option<String>,
    pub(crate) mac: Option<[u8; 6]>,
    pub(crate) oper: Option<&'static str>,
    pub(crate) speed_mbps: Option<u64>,
    pub(crate) wan: bool,
    pub(crate) uplink: bool,
    pub(crate) uplink_reason: Option<&'static str>,
    pub(crate) mac_count: u32,
    pub(crate) wifi_mac_count: u32,
    pub(crate) port_macs: Vec<PortMacFact>,
    pub(crate) neighbours: Vec<NeighbourFact>,
}

impl PortFact {
    /// Design section 2.5: only ports that are up or carry a MAC, a neighbour, or the uplink
    /// verdict are sent in the observation feed.
    pub(crate) fn is_active(&self) -> bool {
        self.oper == Some("up") || self.mac_count > 0 || !self.neighbours.is_empty() || self.uplink
    }
}

/// Bounded topology facts collected from one source poll (SNMP agent or UniFi `stat/device`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TopologyFacts {
    pub(crate) devices: Vec<DeviceFact>,
    pub(crate) ports: Vec<PortFact>,
    pub(crate) drops: TopologyDrops,
}

fn add_drop(dst: &mut u32, n: usize) {
    *dst = dst.saturating_add(u32::try_from(n).unwrap_or(u32::MAX));
}

/// REQ: DSC-918, DSC-004 (design section 2.2) — enforces all topology bounds deterministically:
/// - At most 256 devices (ports of dropped devices are dropped and counted).
/// - Active ports only; at most 128 per device and 4,096 overall (highest device key and port
///   index dropped first).
/// - At most 4 neighbours per port and 4,096 overall (highest ports lose rows first).
/// - At most 8 listed MACs on a non-uplink port, or at most 16 matched infrastructure MACs on a
///   port over 8; at most 8,192 port-MAC rows overall (client MACs dropped before infrastructure
///   MACs, highest device key and port index first, highest MAC first).
#[allow(clippy::too_many_lines)] // sequential deterministic bound-enforcement steps
pub(crate) fn cap_facts(facts: &mut TopologyFacts) {
    // 1. Cap devices.
    facts
        .devices
        .sort_by(|a, b| a.device_key.cmp(&b.device_key));
    if facts.devices.len() > TOPOLOGY_MAX_DEVICES {
        let excess = facts.devices.len().saturating_sub(TOPOLOGY_MAX_DEVICES);
        add_drop(&mut facts.drops.devices, excess);
        facts.devices.truncate(TOPOLOGY_MAX_DEVICES);
    }
    let kept_devices: HashSet<String> =
        facts.devices.iter().map(|d| d.device_key.clone()).collect();
    if !kept_devices.is_empty() {
        let before = facts.ports.len();
        facts.ports.retain(|p| kept_devices.contains(&p.device_key));
        add_drop(
            &mut facts.drops.ports,
            before.saturating_sub(facts.ports.len()),
        );
    }

    // 2. Keep active ports only (inactive ports are omitted by rule, not dropped).
    facts.ports.retain(PortFact::is_active);

    // 3. Sort ports and cap per-device (128) then globally (4,096).
    facts.ports.sort_by(|a, b| {
        a.device_key
            .cmp(&b.device_key)
            .then_with(|| a.port_index.cmp(&b.port_index))
            .then_with(|| a.port_id.cmp(&b.port_id))
    });
    let mut per_dev: BTreeMap<String, usize> = BTreeMap::new();
    let mut kept_ports: Vec<PortFact> =
        Vec::with_capacity(facts.ports.len().min(TOPOLOGY_MAX_PORTS));
    for p in facts.ports.drain(..) {
        let count = per_dev.entry(p.device_key.clone()).or_insert(0);
        if *count >= TOPOLOGY_MAX_PORTS_PER_DEVICE {
            add_drop(&mut facts.drops.ports, 1);
            continue;
        }
        *count = count.saturating_add(1);
        kept_ports.push(p);
    }
    if kept_ports.len() > TOPOLOGY_MAX_PORTS {
        let excess = kept_ports.len().saturating_sub(TOPOLOGY_MAX_PORTS);
        add_drop(&mut facts.drops.ports, excess);
        kept_ports.truncate(TOPOLOGY_MAX_PORTS);
    }
    facts.ports = kept_ports;

    // 4. Per-port neighbour, port-MAC, and VLAN bounds.
    let mut total_neighbours = 0usize;
    let mut total_macs = 0usize;
    for p in &mut facts.ports {
        if p.neighbours.len() > TOPOLOGY_MAX_NEIGHBOURS_PER_PORT {
            let excess = p
                .neighbours
                .len()
                .saturating_sub(TOPOLOGY_MAX_NEIGHBOURS_PER_PORT);
            add_drop(&mut facts.drops.neighbours, excess);
            p.neighbours.truncate(TOPOLOGY_MAX_NEIGHBOURS_PER_PORT);
        }
        total_neighbours = total_neighbours.saturating_add(p.neighbours.len());

        let over_eight = p.mac_count as usize > TOPOLOGY_MAX_CLIENT_MACS_PER_PORT;
        p.port_macs.sort_by_key(|m| m.mac);
        if over_eight {
            let before = p.port_macs.len();
            p.port_macs.retain(|m| m.is_infra);
            let removed = before.saturating_sub(p.port_macs.len());
            add_drop(&mut facts.drops.port_macs, removed);
            if p.port_macs.len() > TOPOLOGY_MAX_INFRA_MACS_PER_UPLINK_PORT {
                let excess = p
                    .port_macs
                    .len()
                    .saturating_sub(TOPOLOGY_MAX_INFRA_MACS_PER_UPLINK_PORT);
                add_drop(&mut facts.drops.port_macs, excess);
                p.port_macs
                    .truncate(TOPOLOGY_MAX_INFRA_MACS_PER_UPLINK_PORT);
            }
        } else if p.port_macs.len() > TOPOLOGY_MAX_CLIENT_MACS_PER_PORT {
            let excess = p
                .port_macs
                .len()
                .saturating_sub(TOPOLOGY_MAX_CLIENT_MACS_PER_PORT);
            add_drop(&mut facts.drops.port_macs, excess);
            p.port_macs.truncate(TOPOLOGY_MAX_CLIENT_MACS_PER_PORT);
        }
        for m in &mut p.port_macs {
            m.vlans.sort_unstable();
            m.vlans.dedup();
            m.vlans.truncate(TOPOLOGY_MAX_VLANS_PER_MAC);
        }
        total_macs = total_macs.saturating_add(p.port_macs.len());
    }

    // 5. Global neighbour cap: highest (device_key, port_index) loses rows first.
    if total_neighbours > TOPOLOGY_MAX_NEIGHBOURS {
        let mut to_drop = total_neighbours.saturating_sub(TOPOLOGY_MAX_NEIGHBOURS);
        for p in facts.ports.iter_mut().rev() {
            while to_drop > 0 && p.neighbours.pop().is_some() {
                to_drop = to_drop.saturating_sub(1);
                add_drop(&mut facts.drops.neighbours, 1);
            }
            if to_drop == 0 {
                break;
            }
        }
    }

    // 6. Global port-MAC cap: client MACs before infra MACs, highest device/port/MAC first.
    if total_macs > TOPOLOGY_MAX_PORT_MACS {
        let mut to_drop = total_macs.saturating_sub(TOPOLOGY_MAX_PORT_MACS);
        for drop_infra in [false, true] {
            for p in facts.ports.iter_mut().rev() {
                if to_drop == 0 {
                    break;
                }
                let mut idx = p.port_macs.len();
                while to_drop > 0 && idx > 0 {
                    idx = idx.saturating_sub(1);
                    let matches = p
                        .port_macs
                        .get(idx)
                        .is_some_and(|m| m.is_infra == drop_infra);
                    if matches {
                        p.port_macs.remove(idx);
                        to_drop = to_drop.saturating_sub(1);
                        add_drop(&mut facts.drops.port_macs, 1);
                    }
                }
            }
        }
    }
}
