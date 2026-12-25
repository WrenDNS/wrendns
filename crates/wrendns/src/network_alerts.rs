// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-919, API-901 (T46.1, ADR-1131 point 11, Proposed ADR-1168) — pure evaluators for the
//! 10 M46 Milestone C node alert rules.
//!
//! Each evaluator is a pure function over the single node store designated by
//! `docs/design/network-topology.md` §1.3:
//! - Health store (`DiscoveryHealthResponse`): `infra_offline`, `half_duplex`, `interface_errors`,
//!   `link_flapping`, `infra_cpu`, `infra_memory`, `infra_temperature`.
//! - Inventory (`InventoryAlertsSnapshot`): `ip_conflict`, `new_devices_burst`.
//! - Router / DHCP pool reads (`NetworkInfo`): `dhcp_pool_full`.
//!
//! All 10 rules are stateful (not `one_off`): `Engine::step_with` opens once, refreshes the firing
//! summary in place while the condition holds, and resolves once when the condition clears.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use wrendns_api::model::{InventoryAlertsSnapshot, NetworkInfo};
use wrendns_api::observations_api::DiscoveryHealthResponse;
use wrendns_config::schema::{
    DHCP_POOL_FULL_DEFAULT, INFRA_CPU_DEFAULT, INFRA_MEMORY_DEFAULT, INFRA_TEMPERATURE_DEFAULT,
    INTERFACE_ERRORS_DEFAULT, LINK_FLAPPING_DEFAULT, NEW_DEVICES_BURST_DEFAULT,
};

use crate::alerts::Observed;

/// REQ: DSC-919 (T46.1) — an infrastructure device missed two consecutive poll rounds.
pub(crate) fn observe_infra_offline(health: &DiscoveryHealthResponse) -> Observed {
    if !health.enabled || health.privacy_level >= 2 {
        return Vec::new();
    }
    health
        .devices
        .iter()
        .filter(|d| d.offline)
        .map(|d| {
            (
                d.device_key.clone(),
                format!(
                    "infrastructure device {} missed two consecutive poll rounds",
                    d.device_key
                ),
            )
        })
        .collect()
}

/// REQ: DSC-919 (T46.1) — an active port is running at half duplex.
pub(crate) fn observe_half_duplex(health: &DiscoveryHealthResponse) -> Observed {
    if !health.enabled || health.privacy_level >= 2 {
        return Vec::new();
    }
    health
        .ports
        .iter()
        .filter(|p| p.full_duplex == Some(false) && p.oper.as_deref().is_none_or(|o| o == "up"))
        .map(|p| {
            let subject = format!("{}|{}", p.device_key, p.port_id);
            (
                subject.clone(),
                format!("port {subject} is running at half duplex"),
            )
        })
        .collect()
}

/// REQ: DSC-919 (T46.1) — new receive + transmit interface errors recorded in the latest poll
/// round meet or exceed `threshold` (default 1). Backwards counters contribute 0.
pub(crate) fn observe_interface_errors(
    health: &DiscoveryHealthResponse,
    threshold: Option<f64>,
) -> Observed {
    if !health.enabled || health.privacy_level >= 2 {
        return Vec::new();
    }
    let limit = threshold.unwrap_or(INTERFACE_ERRORS_DEFAULT);
    health
        .ports
        .iter()
        .filter(|p| f64::from(p.error_delta) >= limit)
        .map(|p| {
            let subject = format!("{}|{}", p.device_key, p.port_id);
            (
                subject.clone(),
                format!(
                    "port {subject} recorded {} new interface error(s) in the latest poll round (threshold {limit:.0})",
                    p.error_delta
                ),
            )
        })
        .collect()
}

/// REQ: DSC-919 (T46.1) — port operational state changes in the last hour meet or exceed
/// `threshold` (default 3).
pub(crate) fn observe_link_flapping(
    health: &DiscoveryHealthResponse,
    threshold: Option<f64>,
) -> Observed {
    if !health.enabled || health.privacy_level >= 2 {
        return Vec::new();
    }
    let limit = threshold.unwrap_or(LINK_FLAPPING_DEFAULT);
    health
        .ports
        .iter()
        .filter(|p| f64::from(p.state_changes_1h) >= limit)
        .map(|p| {
            let subject = format!("{}|{}", p.device_key, p.port_id);
            (
                subject.clone(),
                format!(
                    "port {subject} changed state {} time(s) in the last hour (threshold {limit:.0})",
                    p.state_changes_1h
                ),
            )
        })
        .collect()
}

/// REQ: DSC-919 (T46.1) — infrastructure device CPU usage meets or exceeds `threshold` percent
/// (default 90).
pub(crate) fn observe_infra_cpu(
    health: &DiscoveryHealthResponse,
    threshold: Option<f64>,
) -> Observed {
    if !health.enabled || health.privacy_level >= 2 {
        return Vec::new();
    }
    let limit = threshold.unwrap_or(INFRA_CPU_DEFAULT);
    health
        .devices
        .iter()
        .filter_map(|d| {
            let cpu = d.cpu_pct?;
            (cpu.is_finite() && f64::from(cpu) >= limit).then(|| {
                (
                    d.device_key.clone(),
                    format!(
                        "infrastructure device {} CPU usage is {cpu:.1}% (threshold {limit:.0}%)",
                        d.device_key
                    ),
                )
            })
        })
        .collect()
}

/// REQ: DSC-919 (T46.1) — infrastructure device memory usage meets or exceeds `threshold` percent
/// (default 90).
pub(crate) fn observe_infra_memory(
    health: &DiscoveryHealthResponse,
    threshold: Option<f64>,
) -> Observed {
    if !health.enabled || health.privacy_level >= 2 {
        return Vec::new();
    }
    let limit = threshold.unwrap_or(INFRA_MEMORY_DEFAULT);
    health
        .devices
        .iter()
        .filter_map(|d| {
            let mem = d.mem_pct?;
            (mem.is_finite() && f64::from(mem) >= limit).then(|| {
                (
                    d.device_key.clone(),
                    format!(
                        "infrastructure device {} memory usage is {mem:.1}% (threshold {limit:.0}%)",
                        d.device_key
                    ),
                )
            })
        })
        .collect()
}

/// REQ: DSC-919 (T46.1) — infrastructure device temperature meets or exceeds `threshold` degrees
/// Celsius (default 80).
pub(crate) fn observe_infra_temperature(
    health: &DiscoveryHealthResponse,
    threshold: Option<f64>,
) -> Observed {
    if !health.enabled || health.privacy_level >= 2 {
        return Vec::new();
    }
    let limit = threshold.unwrap_or(INFRA_TEMPERATURE_DEFAULT);
    health
        .devices
        .iter()
        .filter_map(|d| {
            let temp = d.temp_c?;
            (temp.is_finite() && f64::from(temp) >= limit).then(|| {
                (
                    d.device_key.clone(),
                    format!(
                        "infrastructure device {} temperature is {temp:.1} C (threshold {limit:.0} C)",
                        d.device_key
                    ),
                )
            })
        })
        .collect()
}

/// REQ: DSC-919 (T46.1) — unmuted `ip_conflict` findings grouped by conflicted address.
/// Privacy level 0 includes device display names when present; level 1 omits device names (MAC
/// only); level 2 and above return empty.
pub(crate) fn observe_ip_conflict(inv: &InventoryAlertsSnapshot) -> Observed {
    if !inv.enabled || inv.privacy_level >= 2 {
        return Vec::new();
    }
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for entry in &inv.ip_conflicts {
        let subject = entry.address.clone().unwrap_or_else(|| entry.key.clone());
        let label = if inv.privacy_level == 0 {
            match entry.name.as_deref().filter(|n| !n.is_empty()) {
                Some(name) => format!("{name} ({})", entry.key),
                None => entry.key.clone(),
            }
        } else {
            entry.key.clone()
        };
        let list = grouped.entry(subject).or_default();
        if !list.contains(&label) {
            list.push(label);
        }
    }
    grouped
        .into_iter()
        .map(|(subject, claims)| {
            let summary = format!("IP conflict on {subject}: {}", claims.join(", "));
            (subject, summary)
        })
        .collect()
}

/// REQ: DSC-919 (T46.1) — unmuted new devices joining the inventory within 10 minutes meet or
/// exceed `threshold` (default 5). Count only (no device names or MACs); off at privacy level >= 2.
pub(crate) fn observe_new_devices_burst(
    inv: &InventoryAlertsSnapshot,
    threshold: Option<f64>,
) -> Observed {
    if !inv.enabled || inv.privacy_level >= 2 {
        return Vec::new();
    }
    let limit = threshold.unwrap_or(NEW_DEVICES_BURST_DEFAULT);
    if f64::from(inv.new_devices_10m) >= limit {
        vec![(
            "inventory".to_owned(),
            format!(
                "{} new devices joined in the last 10 minutes (threshold {limit:.0})",
                inv.new_devices_10m
            ),
        )]
    } else {
        Vec::new()
    }
}

/// Pool usage snapshot derived from a single `NetworkInfo` entry.
struct PoolUsage<'a> {
    active: u64,
    total: u64,
    pct: f64,
    label: Option<&'a str>,
}

fn pool_usage(net: &NetworkInfo) -> Option<PoolUsage<'_>> {
    if let Some(pool) = &net.dhcp_pool
        && pool.state != "off"
        && pool.total > 0
    {
        let active = u64::from(pool.active);
        let total = u64::from(pool.total);
        #[allow(clippy::cast_precision_loss)]
        let pct = (active as f64) * 100.0 / (total as f64);
        let label =
            (!pool.name.is_empty() && pool.name != net.subnet).then_some(pool.name.as_str());
        return Some(PoolUsage {
            active,
            total,
            pct,
            label,
        });
    }
    let start: Ipv4Addr = net.dhcp_start.as_deref()?.parse().ok()?;
    let end: Ipv4Addr = net.dhcp_end.as_deref()?.parse().ok()?;
    let (s, e) = (u32::from(start), u32::from(end));
    if e < s {
        return None;
    }
    let total = u64::from(e - s).saturating_add(1);
    if total == 0 {
        return None;
    }
    let active = net.devices.saturating_sub(net.outside_pool).min(total);
    #[allow(clippy::cast_precision_loss)]
    let pct = (active as f64) * 100.0 / (total as f64);
    let label = (!net.name.is_empty() && net.name != net.subnet).then_some(net.name.as_str());
    Some(PoolUsage {
        active,
        total,
        pct,
        label,
    })
}

/// REQ: DSC-919 (T46.1, #156) — DHCP pool usage meets or exceeds `threshold` percent (default 85).
/// Prefers WrenDNS's own DHCP pool (`NetworkInfo.dhcp_pool`) when configured and not `off`, else
/// falls back to the router-reported `dhcp_start..=dhcp_end` range. Dedupes by subnet keeping max
/// usage. Privacy level 0 includes the pool/network name; level 1 and above emit CIDR + counts only.
pub(crate) fn observe_dhcp_pool_full(
    networks: &[NetworkInfo],
    privacy_level: u8,
    threshold: Option<f64>,
) -> Observed {
    let limit = threshold.unwrap_or(DHCP_POOL_FULL_DEFAULT);
    let mut best: BTreeMap<String, (f64, String)> = BTreeMap::new();
    for net in networks {
        let Some(u) = pool_usage(net) else {
            continue;
        };
        if u.pct < limit {
            continue;
        }
        let summary = if privacy_level == 0 {
            match u.label {
                Some(name) => format!(
                    "DHCP pool {name} ({}) is {:.1}% full ({}/{} addresses; threshold {limit:.0}%)",
                    net.subnet, u.pct, u.active, u.total
                ),
                None => format!(
                    "DHCP pool {} is {:.1}% full ({}/{} addresses; threshold {limit:.0}%)",
                    net.subnet, u.pct, u.active, u.total
                ),
            }
        } else {
            format!(
                "DHCP pool {} is {:.1}% full ({}/{} addresses; threshold {limit:.0}%)",
                net.subnet, u.pct, u.active, u.total
            )
        };
        let replace = best
            .get(&net.subnet)
            .is_none_or(|(prev_pct, _)| u.pct > *prev_pct);
        if replace {
            best.insert(net.subnet.clone(), (u.pct, summary));
        }
    }
    best.into_iter()
        .map(|(subnet, (_, summary))| (subnet, summary))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::Engine;
    use wrendns_api::model::{InventoryConflictEntry, NetworkDhcpPool};
    use wrendns_api::observations_api::{LiveDeviceHealth, LivePortHealth};
    use wrendns_config::{AlertRule, AlertWhen, SafeString};

    fn health(
        enabled: bool,
        privacy_level: u8,
        devices: Vec<LiveDeviceHealth>,
        ports: Vec<LivePortHealth>,
    ) -> DiscoveryHealthResponse {
        DiscoveryHealthResponse {
            enabled,
            privacy_level,
            node: Some("n1".to_owned()),
            at_unix: 1_700_000_000,
            devices,
            ports,
            ..DiscoveryHealthResponse::default()
        }
    }

    fn dev(key: &str) -> LiveDeviceHealth {
        LiveDeviceHealth {
            source: "snmp:sw1".to_owned(),
            device_key: key.to_owned(),
            last_seen_unix: 1_700_000_000,
            present_rounds: [true, true],
            rounds_seen: 2,
            offline: false,
            cpu_pct: None,
            mem_pct: None,
            storage_pct: None,
            temp_c: None,
        }
    }

    fn port(dev_key: &str, id: &str) -> LivePortHealth {
        LivePortHealth {
            source: "snmp:sw1".to_owned(),
            device_key: dev_key.to_owned(),
            port_id: id.to_owned(),
            oper: Some("up".to_owned()),
            speed_mbps: Some(1000),
            full_duplex: Some(true),
            rx_bps: None,
            tx_bps: None,
            rx_errors: None,
            tx_errors: None,
            error_delta: 0,
            poe_watts: None,
            state_changes_1h: 0,
            flapping: false,
            last_seen_unix: 1_700_000_000,
        }
    }

    fn net(subnet: &str, name: &str) -> NetworkInfo {
        NetworkInfo {
            name: name.to_owned(),
            subnet: subnet.to_owned(),
            vlan: None,
            gateway: None,
            dhcp_start: None,
            dhcp_end: None,
            domain: None,
            purpose: None,
            source: "router".to_owned(),
            router: None,
            group: None,
            addresses: 254,
            devices: 0,
            used_percent: 0.0,
            outside_pool: 0,
            dhcp_pool: None,
            dns_servers: Vec::new(),
        }
    }

    fn alert_rule(when: AlertWhen, for_secs: u32) -> AlertRule {
        AlertRule {
            name: SafeString::new("net").unwrap(),
            when,
            for_secs,
            threshold: None,
            quiet_after_hours: None,
            to: Vec::new(),
            enabled: true,
        }
    }

    /// REQ: DSC-919 (T46.1 AC 1) — table test covering below/at/above boundaries and edge cases
    /// for every one of the 10 M46 node alert rules.
    #[test]
    #[allow(clippy::too_many_lines)] // one table case per rule across all 10 M46 node rules
    fn dsc_919_t46_1_table_tests_all_ten_rules() {
        // 1. infra_offline
        let mut online_dev = dev("snmp:sw1|d1");
        online_dev.present_rounds = [false, true];
        let mut off_dev = dev("snmp:sw1|d2");
        off_dev.present_rounds = [false, false];
        off_dev.offline = true;
        let off = observe_infra_offline(&health(true, 0, vec![online_dev, off_dev], vec![]));
        assert_eq!(off.len(), 1);
        assert_eq!(off[0].0, "snmp:sw1|d2");

        // 2. half_duplex (ignores down ports)
        let mut p_full = port("snmp:sw1|d1", "if1");
        p_full.full_duplex = Some(true);
        let mut p_half_down = port("snmp:sw1|d1", "if2");
        p_half_down.full_duplex = Some(false);
        p_half_down.oper = Some("down".to_owned());
        let mut p_half_up = port("snmp:sw1|d1", "if3");
        p_half_up.full_duplex = Some(false);
        p_half_up.oper = Some("up".to_owned());
        let mut p_half_none_oper = port("snmp:sw1|d1", "if4");
        p_half_none_oper.full_duplex = Some(false);
        p_half_none_oper.oper = None;
        let hd = observe_half_duplex(&health(
            true,
            0,
            vec![],
            vec![p_full, p_half_down, p_half_up, p_half_none_oper],
        ));
        let hd_subjects: Vec<&str> = hd.iter().map(|(s, _)| s.as_str()).collect();
        assert_eq!(hd_subjects, vec!["snmp:sw1|d1|if3", "snmp:sw1|d1|if4"]);

        // 3. interface_errors (default 1, custom 5; backwards counter gives error_delta == 0)
        for (delta, threshold, expected) in [
            (0u16, None, false),
            (1, None, true),
            (2, None, true),
            (4, Some(5.0), false),
            (5, Some(5.0), true),
            (12, Some(5.0), true),
        ] {
            let mut p = port("snmp:sw1|d1", "if1");
            p.error_delta = delta;
            let got = observe_interface_errors(&health(true, 0, vec![], vec![p]), threshold);
            assert_eq!(
                !got.is_empty(),
                expected,
                "interface_errors delta={delta} threshold={threshold:?}"
            );
        }

        // 4. link_flapping (default 3, custom 4)
        for (changes, threshold, expected) in [
            (2u16, None, false),
            (3, None, true),
            (4, None, true),
            (3, Some(4.0), false),
            (4, Some(4.0), true),
            (16, Some(4.0), true),
        ] {
            let mut p = port("snmp:sw1|d1", "if1");
            p.state_changes_1h = changes;
            let got = observe_link_flapping(&health(true, 0, vec![], vec![p]), threshold);
            assert_eq!(
                !got.is_empty(),
                expected,
                "link_flapping changes={changes} threshold={threshold:?}"
            );
        }

        // 5. infra_cpu (default 90, custom 75, guards NaN/Inf)
        for (val, threshold, expected) in [
            (None, None, false),
            (Some(f32::NAN), None, false),
            (Some(f32::INFINITY), None, false),
            (Some(89.9), None, false),
            (Some(90.0), None, true),
            (Some(95.5), None, true),
            (Some(74.9), Some(75.0), false),
            (Some(75.0), Some(75.0), true),
        ] {
            let mut d = dev("snmp:sw1|d1");
            d.cpu_pct = val;
            let got = observe_infra_cpu(&health(true, 0, vec![d], vec![]), threshold);
            assert_eq!(
                !got.is_empty(),
                expected,
                "infra_cpu val={val:?} threshold={threshold:?}"
            );
        }

        // 6. infra_memory (default 90, custom 80, guards NaN/Inf)
        for (val, threshold, expected) in [
            (None, None, false),
            (Some(f32::NAN), None, false),
            (Some(89.9), None, false),
            (Some(90.0), None, true),
            (Some(79.9), Some(80.0), false),
            (Some(80.0), Some(80.0), true),
        ] {
            let mut d = dev("snmp:sw1|d1");
            d.mem_pct = val;
            let got = observe_infra_memory(&health(true, 0, vec![d], vec![]), threshold);
            assert_eq!(
                !got.is_empty(),
                expected,
                "infra_memory val={val:?} threshold={threshold:?}"
            );
        }

        // 7. infra_temperature (default 80, custom 65, guards NaN/Inf)
        for (val, threshold, expected) in [
            (None, None, false),
            (Some(f32::NEG_INFINITY), None, false),
            (Some(79.9), None, false),
            (Some(80.0), None, true),
            (Some(64.9), Some(65.0), false),
            (Some(65.0), Some(65.0), true),
        ] {
            let mut d = dev("snmp:sw1|d1");
            d.temp_c = val;
            let got = observe_infra_temperature(&health(true, 0, vec![d], vec![]), threshold);
            assert_eq!(
                !got.is_empty(),
                expected,
                "infra_temperature val={val:?} threshold={threshold:?}"
            );
        }

        // 8. ip_conflict (grouped by conflicted address)
        let inv_conflict = InventoryAlertsSnapshot {
            enabled: true,
            privacy_level: 0,
            ip_conflicts: vec![
                InventoryConflictEntry {
                    key: "02:00:00:00:00:01".to_owned(),
                    address: Some("198.51.100.10".to_owned()),
                    name: Some("printer".to_owned()),
                },
                InventoryConflictEntry {
                    key: "02:00:00:00:00:02".to_owned(),
                    address: Some("198.51.100.10".to_owned()),
                    name: None,
                },
            ],
            new_devices_10m: 0,
        };
        let conf = observe_ip_conflict(&inv_conflict);
        assert_eq!(conf.len(), 1);
        assert_eq!(conf[0].0, "198.51.100.10");
        assert!(conf[0].1.contains("printer (02:00:00:00:00:01)"));
        assert!(conf[0].1.contains("02:00:00:00:00:02"));

        // 9. new_devices_burst (default 5, custom 3)
        for (count, threshold, expected) in [
            (4u32, None, false),
            (5, None, true),
            (6, None, true),
            (2, Some(3.0), false),
            (3, Some(3.0), true),
        ] {
            let snap = InventoryAlertsSnapshot {
                enabled: true,
                privacy_level: 0,
                ip_conflicts: Vec::new(),
                new_devices_10m: count,
            };
            let got = observe_new_devices_burst(&snap, threshold);
            assert_eq!(
                !got.is_empty(),
                expected,
                "new_devices_burst count={count} threshold={threshold:?}"
            );
        }

        // 10. dhcp_pool_full (WrenDNS pool vs router range vs off pool, default 85, custom 50)
        let mut wren_pool = net("198.51.100.0/24", "Lab");
        wren_pool.dhcp_pool = Some(NetworkDhcpPool {
            name: "lab-pool".to_owned(),
            range_start: "198.51.100.100".to_owned(),
            range_end: "198.51.100.119".to_owned(),
            state: "serving".to_owned(),
            active: 17,
            total: 20,
            router_dhcp_overlap: false,
            relay_agents: Vec::new(),
            boot: Vec::new(),
        });
        assert_eq!(
            observe_dhcp_pool_full(&[wren_pool.clone()], 0, None).len(),
            1
        );
        wren_pool.dhcp_pool.as_mut().unwrap().active = 16; // 80%
        assert_eq!(observe_dhcp_pool_full(&[wren_pool.clone()], 0, None), []);
        assert_eq!(
            observe_dhcp_pool_full(&[wren_pool.clone()], 0, Some(80.0)).len(),
            1
        );
        wren_pool.dhcp_pool.as_mut().unwrap().state = "off".to_owned();
        assert_eq!(observe_dhcp_pool_full(&[wren_pool], 0, Some(50.0)), []);

        let mut router_pool = net("203.0.113.0/24", "Guest");
        router_pool.dhcp_start = Some("203.0.113.10".to_owned());
        router_pool.dhcp_end = Some("203.0.113.29".to_owned()); // 20 addresses
        router_pool.devices = 19;
        router_pool.outside_pool = 2; // 17 in pool = 85%
        assert_eq!(
            observe_dhcp_pool_full(&[router_pool.clone()], 0, None).len(),
            1
        );
        router_pool.outside_pool = 3; // 16 in pool = 80%
        assert_eq!(observe_dhcp_pool_full(&[router_pool.clone()], 0, None), []);
        assert_eq!(
            observe_dhcp_pool_full(&[router_pool], 0, Some(80.0)).len(),
            1
        );

        // Deduplicates by subnet keeping the highest percentage.
        let mut a = net("10.10.0.0/24", "low");
        a.dhcp_start = Some("10.10.0.1".to_owned());
        a.dhcp_end = Some("10.10.0.10".to_owned());
        a.devices = 9;
        let mut b = net("10.10.0.0/24", "high");
        b.dhcp_start = Some("10.10.0.1".to_owned());
        b.dhcp_end = Some("10.10.0.10".to_owned());
        b.devices = 10;
        let dedup = observe_dhcp_pool_full(&[a, b], 0, Some(85.0));
        assert_eq!(dedup.len(), 1);
        assert!(dedup[0].1.contains("100.0%"), "{}", dedup[0].1);
    }

    /// REQ: DSC-919 (T46.1 AC 2) — every rule opens once per subject, refreshes its firing summary
    /// in place without re-notifying, and resolves once when cleared.
    #[test]
    #[allow(clippy::too_many_lines)] // tests open/refresh/resolve across all 10 M46 node rules
    fn dsc_919_t46_1_open_refresh_resolve_per_subject() {
        let mut d_cpu_a = dev("snmp:sw1|d1");
        d_cpu_a.cpu_pct = Some(92.0);
        let mut d_cpu_b = dev("snmp:sw1|d1");
        d_cpu_b.cpu_pct = Some(97.5);
        let mut d_mem_a = dev("snmp:sw1|d1");
        d_mem_a.mem_pct = Some(91.0);
        let mut d_mem_b = dev("snmp:sw1|d1");
        d_mem_b.mem_pct = Some(96.0);
        let mut d_temp_a = dev("snmp:sw1|d1");
        d_temp_a.temp_c = Some(81.0);
        let mut d_temp_b = dev("snmp:sw1|d1");
        d_temp_b.temp_c = Some(88.0);
        let mut d_off = dev("snmp:sw1|d1");
        d_off.offline = true;
        let mut p_hd = port("snmp:sw1|d1", "if1");
        p_hd.full_duplex = Some(false);
        let mut p_err_a = port("snmp:sw1|d1", "if1");
        p_err_a.error_delta = 2;
        let mut p_err_b = port("snmp:sw1|d1", "if1");
        p_err_b.error_delta = 9;
        let mut p_flap_a = port("snmp:sw1|d1", "if1");
        p_flap_a.state_changes_1h = 3;
        let mut p_flap_b = port("snmp:sw1|d1", "if1");
        p_flap_b.state_changes_1h = 7;

        let inv_a = InventoryAlertsSnapshot {
            enabled: true,
            privacy_level: 0,
            ip_conflicts: vec![InventoryConflictEntry {
                key: "02:00:00:00:00:01".to_owned(),
                address: Some("198.51.100.5".to_owned()),
                name: Some("nas".to_owned()),
            }],
            new_devices_10m: 5,
        };
        let inv_b = InventoryAlertsSnapshot {
            enabled: true,
            privacy_level: 0,
            ip_conflicts: vec![
                InventoryConflictEntry {
                    key: "02:00:00:00:00:01".to_owned(),
                    address: Some("198.51.100.5".to_owned()),
                    name: Some("nas".to_owned()),
                },
                InventoryConflictEntry {
                    key: "02:00:00:00:00:02".to_owned(),
                    address: Some("198.51.100.5".to_owned()),
                    name: Some("cam".to_owned()),
                },
            ],
            new_devices_10m: 8,
        };

        let mut pool_a = net("198.51.100.0/24", "Lab");
        pool_a.dhcp_start = Some("198.51.100.1".to_owned());
        pool_a.dhcp_end = Some("198.51.100.10".to_owned());
        pool_a.devices = 9;
        let mut pool_b = pool_a.clone();
        pool_b.devices = 10;

        let cases: Vec<(AlertWhen, Observed, Observed, &str)> = vec![
            (
                AlertWhen::InfraOffline,
                observe_infra_offline(&health(true, 0, vec![d_off.clone()], vec![])),
                observe_infra_offline(&health(true, 0, vec![d_off], vec![])),
                "two consecutive",
            ),
            (
                AlertWhen::HalfDuplex,
                observe_half_duplex(&health(true, 0, vec![], vec![p_hd.clone()])),
                observe_half_duplex(&health(true, 0, vec![], vec![p_hd])),
                "half duplex",
            ),
            (
                AlertWhen::InterfaceErrors,
                observe_interface_errors(&health(true, 0, vec![], vec![p_err_a]), None),
                observe_interface_errors(&health(true, 0, vec![], vec![p_err_b]), None),
                "9 new interface error",
            ),
            (
                AlertWhen::LinkFlapping,
                observe_link_flapping(&health(true, 0, vec![], vec![p_flap_a]), None),
                observe_link_flapping(&health(true, 0, vec![], vec![p_flap_b]), None),
                "7 time(s)",
            ),
            (
                AlertWhen::InfraCpu,
                observe_infra_cpu(&health(true, 0, vec![d_cpu_a], vec![]), None),
                observe_infra_cpu(&health(true, 0, vec![d_cpu_b], vec![]), None),
                "97.5%",
            ),
            (
                AlertWhen::InfraMemory,
                observe_infra_memory(&health(true, 0, vec![d_mem_a], vec![]), None),
                observe_infra_memory(&health(true, 0, vec![d_mem_b], vec![]), None),
                "96.0%",
            ),
            (
                AlertWhen::InfraTemperature,
                observe_infra_temperature(&health(true, 0, vec![d_temp_a], vec![]), None),
                observe_infra_temperature(&health(true, 0, vec![d_temp_b], vec![]), None),
                "88.0 C",
            ),
            (
                AlertWhen::IpConflict,
                observe_ip_conflict(&inv_a),
                observe_ip_conflict(&inv_b),
                "cam",
            ),
            (
                AlertWhen::NewDevicesBurst,
                observe_new_devices_burst(&inv_a, None),
                observe_new_devices_burst(&inv_b, None),
                "8 new devices",
            ),
            (
                AlertWhen::DhcpPoolFull,
                observe_dhcp_pool_full(&[pool_a], 0, None),
                observe_dhcp_pool_full(&[pool_b], 0, None),
                "100.0%",
            ),
        ];

        for (when, first, second, refreshed_substr) in cases {
            let mut engine = Engine::default();
            let rules = [alert_rule(when, 0)];
            let opened = engine.step(100, &rules, &[first]);
            assert_eq!(opened.len(), 1, "{when:?}: open once");
            assert!(opened[0].firing, "{when:?}: firing");

            let refreshed = engine.step(160, &rules, &[second]);
            assert_eq!(refreshed, [], "{when:?}: refresh must not re-notify");
            let active = engine.firing_now(&rules);
            assert_eq!(active.len(), 1, "{when:?}: still one firing entry");
            assert!(
                active[0].summary.contains(refreshed_substr),
                "{when:?}: summary did not refresh: {}",
                active[0].summary
            );

            let resolved = engine.step(220, &rules, &[Vec::new()]);
            assert_eq!(resolved.len(), 1, "{when:?}: resolve once");
            assert!(!resolved[0].firing, "{when:?}: resolved");
            assert!(
                resolved[0].summary.contains(refreshed_substr),
                "{when:?}: resolve carries latest refreshed summary: {}",
                resolved[0].summary
            );
            assert_eq!(engine.firing_now(&rules).len(), 0, "{when:?}: cleared");
        }
    }

    /// REQ: DSC-919 (T46.1 AC 3) — privacy levels 0, 1, 2, 3: no device/network names at level 1;
    /// all 9 discovery/inventory rules emit nothing at level 2 and 3; `dhcp_pool_full` emits CIDR
    /// and counts only at levels 1–3.
    #[test]
    fn dsc_919_t46_1_privacy_levels_0_1_2_3() {
        let mut d = dev("snmp:h1|device");
        d.offline = true;
        d.cpu_pct = Some(95.0);
        d.mem_pct = Some(95.0);
        d.temp_c = Some(95.0);
        let mut p = port("snmp:h1|device", "if1");
        p.full_duplex = Some(false);
        p.error_delta = 5;
        p.state_changes_1h = 5;

        let inv_l1 = InventoryAlertsSnapshot {
            enabled: true,
            privacy_level: 1,
            ip_conflicts: vec![InventoryConflictEntry {
                key: "02:00:00:00:00:01".to_owned(),
                address: Some("198.51.100.9".to_owned()),
                name: Some("secret-laptop".to_owned()),
            }],
            new_devices_10m: 7,
        };
        let conf_l1 = observe_ip_conflict(&inv_l1);
        assert_eq!(conf_l1.len(), 1);
        assert!(!conf_l1[0].1.contains("secret-laptop"), "{}", conf_l1[0].1);

        let mut pool = net("198.51.100.0/24", "example-net");
        pool.dhcp_pool = Some(NetworkDhcpPool {
            name: "secret-pool-name".to_owned(),
            range_start: "198.51.100.10".to_owned(),
            range_end: "198.51.100.19".to_owned(),
            state: "serving".to_owned(),
            active: 9,
            total: 10,
            router_dhcp_overlap: false,
            relay_agents: Vec::new(),
            boot: Vec::new(),
        });
        let p0 = observe_dhcp_pool_full(std::slice::from_ref(&pool), 0, None);
        assert!(p0[0].1.contains("secret-pool-name"));
        for level in [1u8, 2, 3] {
            let got = observe_dhcp_pool_full(std::slice::from_ref(&pool), level, None);
            assert_eq!(got.len(), 1);
            assert!(
                !got[0].1.contains("secret-pool-name"),
                "level {level}: {got:?}"
            );
            assert!(!got[0].1.contains("example-net"), "level {level}: {got:?}");
            assert!(
                got[0].1.contains("198.51.100.0/24"),
                "level {level}: {got:?}"
            );
        }

        for level in [2u8, 3] {
            let h = health(true, level, vec![d.clone()], vec![p.clone()]);
            assert_eq!(observe_infra_offline(&h), []);
            assert_eq!(observe_half_duplex(&h), []);
            assert_eq!(observe_interface_errors(&h, None), []);
            assert_eq!(observe_link_flapping(&h, None), []);
            assert_eq!(observe_infra_cpu(&h, None), []);
            assert_eq!(observe_infra_memory(&h, None), []);
            assert_eq!(observe_infra_temperature(&h, None), []);
            let inv_hi = InventoryAlertsSnapshot {
                privacy_level: level,
                ..inv_l1.clone()
            };
            assert_eq!(observe_ip_conflict(&inv_hi), []);
            assert_eq!(observe_new_devices_burst(&inv_hi, None), []);
        }
    }
}
