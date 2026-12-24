// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918, DSC-004, DSC-001, DSC-015, API-901 (T38.10, ADR-1131 points 1-3; design
//! `docs/design/network-topology.md` milestone A1 and A3 Node AC 4-5) — tests for topology facts,
//! port caps, numeric-only port IDs, gating, infra parent suppression, batch markers, 4 MiB ring
//! fit, and privacy-level-1 canary protection.

#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

use serde_json::{Value, json};
use wrendns_api::observations_api::FeedRequest;
use wrendns_config::{Config, Loader, SnmpTable};

use super::adapters::batch_from_observations_with_topology;
use super::feed::{
    Feed, MAX_TRACKED_TOPOLOGY, Producer, SNAPSHOT_MIN_BYTES_TOPOLOGY, TOPOLOGY_MAX_PORTS, cursor,
};
use super::model::{RecKind, Record, SourceBatch, SourceId};
use super::privacy::is_port_id;
use super::runtime::Runtime as CmdbRuntime;
use super::thread::Feeds;
use crate::discovery::reads::devices_with_topology;
use crate::discovery::runtime::{Own, Runtime as DiscoveryRuntime};
use crate::discovery::snmp_fixtures::{Clock, FakeMib, SWITCH};
use crate::discovery::snmp_job::{AuthSpec, Secret, SnmpRequest};
use crate::discovery::snmp_tables::{Context, InfraSet, Row, interpret};
use crate::discovery::topology::{
    DeviceFact, NeighbourFact, PortFact, PortMacFact, TOPOLOGY_MAX_CLIENT_MACS_PER_PORT,
    TOPOLOGY_MAX_DEVICES, TOPOLOGY_MAX_INFRA_MACS_PER_UPLINK_PORT, TOPOLOGY_MAX_NEIGHBOURS,
    TOPOLOGY_MAX_NEIGHBOURS_PER_PORT, TOPOLOGY_MAX_PORT_MACS, TOPOLOGY_MAX_PORTS_PER_DEVICE,
    TopologyDrops, TopologyFacts, cap_facts,
};

const NOW: u64 = 1_800_000_000;
const AT: i64 = 1_800_000_000;

fn producer_at(ring_mib: u32, level: u8, topology: bool) -> (Arc<Feed>, Producer) {
    let feed = Arc::new(Feed::default());
    feed.start_with_topology("node-a", ring_mib, level, topology);
    let p = Producer::new(Arc::clone(&feed), "cluster-1", "node-a");
    (feed, p)
}

fn ctx(level: u8) -> super::feed::Ctx<'static> {
    static NOWHERE: fn(IpAddr) -> Option<String> = |_| None;
    super::feed::Ctx {
        level,
        locate: &NOWHERE,
        key_gen: crate::privacy::key_generation(),
    }
}

fn read_all(feed: &Feed, after: &str, level: u8) -> Vec<Value> {
    let mut cur = after.to_owned();
    let mut items = Vec::new();
    loop {
        let req = FeedRequest {
            after: Some(cur.clone()),
            limit: 500,
            max_bytes: 1 << 20,
            min_level: level,
            by: "test".into(),
        };
        let page = feed.page(&req, level).unwrap();
        items.extend(page.items);
        if !page.more {
            break;
        }
        cur = page.next;
    }
    items
}

fn epoch_of(feed: &Feed, level: u8) -> u64 {
    let st = feed.status_with_discovery(true, level, true);
    u64::from_str_radix(st.epoch.as_deref().unwrap(), 16).unwrap()
}

fn mac_at(i: u32) -> [u8; 6] {
    [
        0x02,
        ((i >> 24) & 0xff) as u8,
        ((i >> 16) & 0xff) as u8,
        ((i >> 8) & 0xff) as u8,
        (i & 0xff) as u8,
        0x01,
    ]
}

fn own_primary() -> Own {
    Own {
        node_id: "0123456789abcdef".into(),
        name: "node-a".into(),
        primary: true,
        ephemeral: false,
        witness: false,
    }
}

fn load_cfg(toml: &str) -> Config {
    Loader::new().toml_str("t", toml).load().unwrap().config
}

/// REQ: DSC-918 (A1 AC 1) — SNMP switch fixture emits device facts and per-port counts/uplinks;
/// UniFi switch emits `unifi_uplink`, `lldp_infra`, `mac_count`, `wan`, `port_macs`, `neighbours`.
#[test]
fn dsc_918_a1_switch_port_counts_and_uplinks() {
    let clock = Clock::new();
    let mut mib = FakeMib::from_walk(SWITCH, &clock);
    let req = SnmpRequest {
        agent: "sw1".into(),
        address: "10.0.10.2".parse().unwrap(),
        port: 161,
        auth: AuthSpec::V2c {
            community: Secret::new(b"c".to_vec()),
        },
        tables: vec![
            SnmpTable::Arp,
            SnmpTable::Ifmib,
            SnmpTable::Bridge,
            SnmpTable::Lldp,
        ],
        max_repetitions: 10,
        known: None,
    };
    let rows = crate::discovery::snmp_poll::run(&mut mib, &mut clock.clone(), &req, false).rows;
    let mut infra = InfraSet::default();
    infra.macs.insert(crate::discovery::snmp_tables::Mac([
        0x70, 0xa7, 0x41, 0xaa, 0x00, 0x01,
    ]));
    let wifi = HashSet::new();
    let cx = Context {
        agent: "sw1",
        subnets: &[],
        infra: &infra,
        now: NOW,
        collect_topology: true,
        wifi_macs: &wifi,
    };
    let out = interpret(&rows, &cx);
    let topo = out.topology.as_ref().expect("snmp topology");
    assert_eq!(topo.devices.len(), 1);
    let p24 = topo.ports.iter().find(|p| p.port_id == "if24").unwrap();
    assert!(p24.uplink);
    assert_eq!(p24.uplink_reason, Some("mac_count"));
    assert_eq!(p24.mac_count, 12);
    assert!(
        p24.port_macs.is_empty(),
        "mac_count uplink drops client MACs"
    );

    let p23 = topo.ports.iter().find(|p| p.port_id == "if23").unwrap();
    assert!(p23.uplink);
    assert_eq!(p23.uplink_reason, Some("lldp_infra"));
    assert_eq!(p23.mac_count, 2);

    let p3 = topo.ports.iter().find(|p| p.port_id == "if3").unwrap();
    assert!(!p3.uplink);
    assert_eq!(p3.mac_count, 1);
    assert_eq!(p3.port_macs.len(), 1);
    assert_eq!(p3.port_macs[0].vlans, vec![10]);

    // UniFi counterpart.
    let unifi = json!({ "data": [
        {
            "_id": "u1", "mac": "aa:bb:cc:00:00:01", "ip": "192.0.2.10",
            "name": "Core-SW", "type": "usw",
            "uplink": { "port_idx": 24 },
            "lldp_table": [
                {
                    "chassis_id": "aa:bb:cc:00:00:02", "chassis_name": "Edge-AP",
                    "port_id": "eth0", "local_port_idx": 5
                },
                {
                    "chassis_descr": "CANARY-DESCR-ONLY",
                    "local_port_idx": 7
                }
            ],
            "port_table": [
                { "port_idx": 1, "is_wan": true, "up": true, "speed": 2500 },
                { "port_idx": 2, "up": true, "speed": 1000, "mac_table": [
                    { "mac": "02:00:00:00:00:10", "vlan": 20 }
                ]},
                { "port_idx": 5, "up": true, "mac_table": [
                    { "mac": "aa:bb:cc:00:00:02", "vlan": 1 },
                    { "mac": "02:00:00:00:00:20", "vlan": 20 }
                ]},
                { "port_idx": 6, "up": true, "mac_table": [
                    { "mac": "aa:bb:cc:00:00:02", "vlan": 1 },
                    { "mac": "02:00:00:00:00:31", "vlan": 20 },
                    { "mac": "02:00:00:00:00:32", "vlan": 20 },
                    { "mac": "02:00:00:00:00:33", "vlan": 20 },
                    { "mac": "02:00:00:00:00:34", "vlan": 20 },
                    { "mac": "02:00:00:00:00:35", "vlan": 20 },
                    { "mac": "02:00:00:00:00:36", "vlan": 20 },
                    { "mac": "02:00:00:00:00:37", "vlan": 20 },
                    { "mac": "02:00:00:00:00:38", "vlan": 20 },
                    { "mac": "02:00:00:00:00:39", "vlan": 20 }
                ]},
                { "port_idx": 7, "up": true, "mac_table": [
                    { "mac": "02:00:00:00:00:70", "vlan": 10 },
                    { "mac": "02:00:00:00:00:70", "vlan": 20 }
                ]},
                { "port_idx": 24, "is_uplink": true, "up": true },
            ],
        },
        { "mac": "aa:bb:cc:00:00:02", "name": "Edge-AP", "type": "uap" },
    ]});
    let empty_infra = HashSet::new();
    let dev = devices_with_topology(&unifi, "udm", NOW, true, &empty_infra, &wifi);
    let utopo = dev.topology.as_ref().expect("unifi topology");
    let up1 = utopo.ports.iter().find(|p| p.port_id == "port1").unwrap();
    assert!(up1.wan);
    let up24 = utopo.ports.iter().find(|p| p.port_id == "port24").unwrap();
    assert!(up24.uplink && up24.uplink_reason == Some("unifi_uplink"));
    // Design §2.2: ports with <= 8 MACs keep their full MAC list even when marked uplink by LLDP.
    let up5 = utopo.ports.iter().find(|p| p.port_id == "port5").unwrap();
    assert!(up5.uplink && up5.uplink_reason == Some("lldp_infra"));
    assert_eq!(up5.port_macs.len(), 2, "port <= 8 MACs keeps both MACs");
    assert_eq!(up5.port_macs.iter().filter(|m| m.is_infra).count(), 1);
    assert_eq!(up5.port_macs.iter().filter(|m| !m.is_infra).count(), 1);
    // Ports with > 8 MACs drop client MACs and retain matched infra MACs only.
    let up6 = utopo.ports.iter().find(|p| p.port_id == "port6").unwrap();
    assert!(up6.uplink && up6.uplink_reason == Some("mac_count"));
    assert_eq!(up6.mac_count, 10);
    assert_eq!(up6.port_macs.len(), 1);
    assert!(up6.port_macs[0].is_infra);
    // One MAC learned on two VLANs counts once with both VLANs; chassis_descr is never used/sent.
    let up7 = utopo.ports.iter().find(|p| p.port_id == "port7").unwrap();
    assert_eq!(up7.mac_count, 1);
    assert_eq!(up7.port_macs.len(), 1);
    assert_eq!(up7.port_macs[0].vlans, vec![10, 20]);
    assert!(
        up7.neighbours
            .iter()
            .all(|n| n.chassis_name.is_none() && n.sys_name.is_none()),
        "chassis_descr must not become a neighbour name: {:?}",
        up7.neighbours
    );
    assert!(
        !format!("{utopo:?}").contains("CANARY-DESCR-ONLY"),
        "chassis_descr must not appear in topology facts"
    );

    // Two SNMP agents linked by LLDP at level 1 emit `neighbours` and no `parent` on either device.
    let _key = crate::privacy::test_key_lock();
    let (feed, mut prod) = producer_at(4, 1, true);
    let m1 = crate::discovery::snmp_tables::Mac([0xaa, 0xbb, 0xcc, 0x11, 0x00, 0x01]);
    let m2 = crate::discovery::snmp_tables::Mac([0xaa, 0xbb, 0xcc, 0x11, 0x00, 0x02]);
    for (agent, own_mac, peer_mac, peer_name) in
        [("sw-a", m1, m2, "SW-B"), ("sw-b", m2, m1, "SW-A")]
    {
        let rows = vec![
            Row::SysName {
                name: agent.to_ascii_uppercase(),
            },
            Row::Iface {
                index: 1,
                name: "gi1".into(),
                descr: String::new(),
                oper: Some(1),
                mac: Some(own_mac),
                alias: String::new(),
                speed_mbps: Some(1000),
            },
            Row::Lldp {
                port: 1,
                chassis: Some(peer_mac),
                chassis_addr: None,
                chassis_name: String::new(),
                port_id: "gi1/0/1".into(),
                port_id_subtype: Some(5),
                port_desc: "link".into(),
                sys_name: peer_name.into(),
                man_addr: None,
            },
        ];
        let mut peer_infra = InfraSet::default();
        peer_infra.macs.insert(peer_mac);
        let cx_pair = Context {
            agent,
            subnets: &[],
            infra: &peer_infra,
            now: NOW,
            collect_topology: true,
            wifi_macs: &wifi,
        };
        let out_pair = interpret(&rows, &cx_pair);
        let b = batch_from_observations_with_topology(
            &out_pair.observations,
            out_pair.topology.as_ref(),
            SourceId::named("snmp", agent),
            AT,
        );
        prod.observe(&b, &ctx(1));
    }
    let pair_items = read_all(&feed, &cursor(epoch_of(&feed, 1), 0), 1);
    let pair_devs: Vec<&Value> = pair_items
        .iter()
        .filter(|i| i["ci_category"] == "device")
        .collect();
    let pair_ports: Vec<&Value> = pair_items
        .iter()
        .filter(|i| i["ci_category"] == "interface")
        .collect();
    let pair_infra: Vec<&Value> = pair_devs
        .iter()
        .copied()
        .filter(|d| d.get("stable_keys").is_some())
        .collect();
    assert_eq!(pair_infra.len(), 2, "{pair_items:?}");
    assert!(pair_devs.iter().all(|d| d.get("parent").is_none()));
    assert_eq!(pair_ports.len(), 2, "{pair_items:?}");
    assert!(
        pair_ports.iter().all(|p| p["attrs"]["neighbours"]
            .as_array()
            .is_some_and(|a| !a.is_empty())),
        "{pair_ports:?}"
    );
}

/// REQ: DSC-918 (A1 AC 2) — non-MAC LLDP neighbours stay in topology facts (while `lldp_no_mac`
/// still counts them), and ports over 8 learned MACs emit counts (including `wifi_mac_count`).
#[test]
fn dsc_918_a1_non_mac_neighbour_and_over_eight_port() {
    let mut rows = vec![
        Row::Iface {
            index: 107,
            name: "gi1/0/7".into(),
            descr: String::new(),
            oper: Some(1),
            mac: None,
            alias: String::new(),
            speed_mbps: Some(1000),
        },
        Row::LldpLoc {
            port: 7,
            id: "gi1/0/7".into(),
            desc: String::new(),
        },
        Row::Lldp {
            port: 7,
            chassis: None,
            chassis_addr: Some("192.0.2.44".parse().unwrap()),
            chassis_name: "printer-x".into(),
            port_id: "eth0".into(),
            port_id_subtype: Some(5),
            port_desc: "NIC".into(),
            sys_name: "PrinterX".into(),
            man_addr: Some("192.0.2.44".parse().unwrap()),
        },
        Row::PortIf { port: 7, ifi: 107 },
    ];
    let mut wifi = HashSet::new();
    for i in 1..=10u8 {
        let m = [0x02, 0, 0, 0, 0, i];
        if i <= 3 {
            wifi.insert(crate::discovery::snmp_tables::Mac(m));
        }
        rows.push(Row::Fdb {
            mac: crate::discovery::snmp_tables::Mac(m),
            port: 7,
            fdb: None,
            status: Some(3),
        });
    }
    let infra = InfraSet::default();
    let cx = Context {
        agent: "sw1",
        subnets: &[],
        infra: &infra,
        now: NOW,
        collect_topology: true,
        wifi_macs: &wifi,
    };
    let out = interpret(&rows, &cx);
    assert_eq!(out.counts.lldp_no_mac, 1);
    let topo = out.topology.as_ref().unwrap();
    let p = topo.ports.iter().find(|p| p.port_id == "if107").unwrap();
    assert_eq!(p.mac_count, 10);
    assert_eq!(p.wifi_mac_count, 3);
    assert!(p.uplink && p.uplink_reason == Some("mac_count"));
    assert_eq!(p.neighbours.len(), 1);
    assert_eq!(p.neighbours[0].address, Some("192.0.2.44".parse().unwrap()));
    assert_eq!(p.neighbours[0].sys_name.as_deref(), Some("printerx"));
}

/// REQ: DSC-918 (A1 AC 3) — 20,000-MAC synthetic input obeys every topology bound and produces
/// deterministic drop counts.
#[test]
fn dsc_918_a1_caps_and_deterministic_drops() {
    let mut facts = TopologyFacts::default();
    for d in 0..300u32 {
        facts.devices.push(DeviceFact {
            device_key: format!("d{d:04}"),
            primary_mac: Some(mac_at(d)),
            macs: vec![mac_at(d)],
            bssids: Vec::new(),
            addresses: Vec::new(),
            sys_name: None,
            model: None,
            role: None,
        });
    }
    let mut mac_seq = 1_000u32;
    for d in 0..256u32 {
        for p in 0..140u32 {
            let mut port_macs = Vec::new();
            let count = if p == 0 {
                20
            } else if p < 20 {
                10
            } else {
                1
            };
            for _ in 0..count {
                if mac_seq < 21_000 {
                    port_macs.push(PortMacFact {
                        mac: mac_at(mac_seq),
                        vlans: (1..=20u16).collect(),
                        randomised: false,
                        is_infra: p == 0,
                    });
                    mac_seq += 1;
                }
            }
            let neighbours = (0..6u8)
                .map(|n| NeighbourFact {
                    mac: Some(mac_at(50_000 + u32::from(n))),
                    ..NeighbourFact::default()
                })
                .collect();
            let mac_count = u32::try_from(port_macs.len()).unwrap();
            facts.ports.push(PortFact {
                device_key: format!("d{d:04}"),
                port_id: format!("if{}", p + 1),
                port_index: p + 1,
                if_index: Some(p + 1),
                oper: Some("up"),
                uplink: p == 0,
                mac_count,
                port_macs,
                neighbours,
                ..PortFact::default()
            });
        }
    }
    let mut clone = facts.clone();
    cap_facts(&mut facts);
    cap_facts(&mut clone);
    assert_eq!(facts, clone, "cap_facts must be deterministic");
    assert_eq!(facts.devices.len(), TOPOLOGY_MAX_DEVICES);
    assert!(facts.drops.devices > 0);
    assert_eq!(facts.ports.len(), 4_096);
    assert!(facts.drops.ports > 0);
    let total_pm: usize = facts.ports.iter().map(|p| p.port_macs.len()).sum();
    let total_n: usize = facts.ports.iter().map(|p| p.neighbours.len()).sum();
    assert!(total_pm <= TOPOLOGY_MAX_PORT_MACS);
    assert!(total_n <= TOPOLOGY_MAX_NEIGHBOURS);
    for p in &facts.ports {
        assert!(p.neighbours.len() <= TOPOLOGY_MAX_NEIGHBOURS_PER_PORT);
        let max_m = if p.mac_count > 8 {
            TOPOLOGY_MAX_INFRA_MACS_PER_UPLINK_PORT
        } else {
            TOPOLOGY_MAX_CLIENT_MACS_PER_PORT
        };
        assert!(p.port_macs.len() <= max_m);
        for pm in &p.port_macs {
            assert!(pm.vlans.len() <= 16);
        }
    }
    let max_per_dev = facts
        .ports
        .iter()
        .filter(|p| p.device_key == "d0000")
        .count();
    assert!(max_per_dev <= TOPOLOGY_MAX_PORTS_PER_DEVICE);
}

/// REQ: DSC-918 (A1 AC 4, A3 Node AC 5) — port identities are strictly `if<index>`/`port<idx>` in
/// `source_record_id`, `parent.source_record_id`, `port`, and `raw.port_id`; non-numeric values are
/// hashed at level 1.
#[test]
fn dsc_918_a1_a3_port_ids_are_numeric_only() {
    let _key = crate::privacy::test_key_lock();
    assert!(is_port_id("if3"));
    assert!(is_port_id("port12"));
    assert!(!is_port_id("Gi1/0/3"));
    assert!(!is_port_id("CANARY-PORT"));

    let (feed, mut p) = producer_at(4, 1, true);
    let origin = SourceId::named("snmp", "sw1");
    let src = origin.key();
    let mut bad_port = Record::new(&src, &format!("{src}|sw1|CANARY-PORT"), RecKind::Port, AT);
    bad_port
        .text("owner", format!("{src}|sw1"))
        .text("port_id", "CANARY-PORT");
    let mut good_port = Record::new(&src, &format!("{src}|sw1|if3"), RecKind::Port, AT);
    good_port
        .text("owner", format!("{src}|sw1"))
        .text("port_id", "if3");
    let mut client = Record::new(&src, "02:00:00:00:00:55", RecKind::Device, AT);
    client
        .text("mac", "02:00:00:00:00:55")
        .text("attached_owner", format!("{src}|sw1"))
        .text("attached_port", "CANARY-PORT");
    p.observe(
        &SourceBatch::new(origin, vec![bad_port, good_port, client], true, AT),
        &ctx(1),
    );
    let items = read_all(&feed, &cursor(epoch_of(&feed, 1), 0), 1);
    assert_eq!(items.len(), 3);
    let dumped = serde_json::to_string(&items).unwrap();
    assert!(!dumped.contains("CANARY-PORT"), "{dumped}");
    assert!(
        items
            .iter()
            .any(|i| i["port"] == "if3" && i["raw"]["port_id"] == "if3"),
        "{items:?}"
    );
}

/// REQ: DSC-918 (A1 AC 6) — topology defaults, `ring_mib` effective value, and gating:
/// discovery + feed -> 4 MiB ring / 8 MiB snapshot / 20,480 cap; feed alone -> 2 MiB / 4 MiB / 16,384.
#[test]
fn dsc_918_a1_gating_and_effective_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let own = own_primary();
    let disc = DiscoveryRuntime::default();
    let cmdb = CmdbRuntime::default();

    let feed_only = load_cfg("[cmdb_feed]\nenabled = true\n");
    assert_eq!(feed_only.cmdb_feed.ring_mib, None);
    disc.reconcile(
        disc.next_generation(),
        &feed_only,
        dir.path(),
        &own,
        None,
        None,
        None,
    );
    cmdb.reconcile(
        cmdb.next_generation(),
        &feed_only,
        dir.path(),
        &own,
        Feeds::default(),
    );
    let st = cmdb.feed_status();
    assert!(!st.topology);
    assert_eq!(st.default_ring_mib, 2);
    assert_eq!(st.ring_capacity_bytes, 2 << 20);
    assert_eq!(st.snapshot_capacity_bytes, 4 << 20);
    assert_eq!(st.max_tracked, 16_384);

    let both = load_cfg("[discovery]\nenabled = true\n[cmdb_feed]\nenabled = true\n");
    disc.reconcile(
        disc.next_generation(),
        &both,
        dir.path(),
        &own,
        None,
        None,
        None,
    );
    cmdb.reconcile(
        cmdb.next_generation(),
        &both,
        dir.path(),
        &own,
        Feeds::default(),
    );
    let st = cmdb.feed_status();
    assert!(st.topology);
    assert_eq!(st.default_ring_mib, 4);
    assert_eq!(st.ring_capacity_bytes, 4 << 20);
    assert_eq!(
        st.snapshot_capacity_bytes,
        SNAPSHOT_MIN_BYTES_TOPOLOGY as u64
    );
    assert_eq!(st.max_tracked, MAX_TRACKED_TOPOLOGY as u64);

    disc.stop();
    cmdb.stop();
}

/// REQ: DSC-918 (A1 AC 7) — infrastructure devices never emit a client `parent` link even if an
/// observation had `port_ref`; names are trimmed and lower-cased in topology facts.
#[test]
fn dsc_918_a1_infra_has_no_parent_and_names_are_normalised() {
    let (feed, mut p) = producer_at(4, 0, true);
    let origin = SourceId::named("snmp", "sw1");
    let mut obs = crate::discovery::inventory::Observation::new(
        crate::discovery::inventory::Source::Snmp,
        NOW,
    );
    obs.mac = Some([0xaa, 0xbb, 0xcc, 0, 0, 1]);
    obs.hint_mut().device_key = Some("sw1".into());
    obs.hint_mut().port_ref = Some(("sw0".into(), "if1".into()));
    let topo = TopologyFacts {
        devices: vec![DeviceFact {
            device_key: "sw1".into(),
            primary_mac: Some([0xaa, 0xbb, 0xcc, 0, 0, 1]),
            macs: vec![[0xaa, 0xbb, 0xcc, 0, 0, 1], [0xaa, 0xbb, 0xcc, 0, 0, 2]],
            bssids: vec![[0xaa, 0xbb, 0xcc, 0, 0, 3]],
            addresses: vec!["192.0.2.2".parse().unwrap()],
            sys_name: crate::discovery::topology::norm_topo_name("  Core-SW  "),
            model: Some("USW-24".into()),
            role: Some("usw".into()),
        }],
        ports: Vec::new(),
        drops: TopologyDrops::default(),
    };
    let batch = batch_from_observations_with_topology(&[obs], Some(&topo), origin, AT);
    p.observe(&batch, &ctx(0));
    let items = read_all(&feed, &cursor(epoch_of(&feed, 0), 0), 0);
    let dev = items
        .iter()
        .find(|i| i["ci_category"] == "device")
        .expect("infra device record");
    assert!(dev.get("parent").is_none(), "infra must not have parent");
    assert_eq!(dev["attrs"]["sys_name"], "core-sw");
    assert_eq!(dev["macs"].as_array().unwrap().len(), 2);
}

/// REQ: DSC-918 (A1 AC 8) — complete batches advance per-source `batch_seq` and `end_cursor`,
/// hashed at level 1 to match `source_instance`.
#[test]
fn dsc_918_a1_batch_markers_hashed_at_level_1() {
    let _key = crate::privacy::test_key_lock();
    let (feed, mut p) = producer_at(4, 1, true);
    let origin = SourceId::named("snmp", "CANARY-SW");
    let src = origin.key();
    let mut d = Record::new(&src, "02:00:00:00:00:01", RecKind::Device, AT);
    d.text("mac", "02:00:00:00:00:01");
    p.observe(
        &SourceBatch::new(origin.clone(), vec![d.clone()], true, AT),
        &ctx(1),
    );
    let st1 = feed.status_with_discovery(true, 1, true);
    assert_eq!(st1.batches.len(), 1);
    assert_eq!(st1.batches[0].batch_seq, 1);
    assert_eq!(
        st1.batches[0].end_cursor,
        cursor(epoch_of(&feed, 1), st1.head)
    );
    assert!(!st1.batches[0].source.contains("CANARY-SW"));
    assert_eq!(
        st1.batches[0].source,
        format!("snmp:{}", crate::cmdb::view::shown("CANARY-SW", 1))
    );
    // Incomplete batch does not advance batch_seq.
    p.observe(
        &SourceBatch::new(origin.clone(), vec![d.clone()], false, AT + 10),
        &ctx(1),
    );
    assert_eq!(
        feed.status_with_discovery(true, 1, true).batches[0].batch_seq,
        1
    );
    // Next complete batch advances batch_seq to 2.
    p.observe(&SourceBatch::new(origin, vec![d], true, AT + 60), &ctx(1));
    assert_eq!(
        feed.status_with_discovery(true, 1, true).batches[0].batch_seq,
        2
    );
    // `cluster` and `cluster#networks` share origin kind "cluster" but must emit distinct labels.
    let cl = SourceId::fixed("cluster");
    let mut node_rec = Record::new("cluster", "node:0123456789abcdef", RecKind::Node, AT + 60);
    node_rec.text("node", "0123456789abcdef");
    let mut net_rec = Record::new("cluster", "net:10.0.0.0/24|lan", RecKind::Network, AT + 60);
    net_rec.text("cidr", "10.0.0.0/24");
    p.observe(
        &SourceBatch::new(cl.clone(), vec![node_rec], true, AT + 60),
        &ctx(1),
    );
    p.observe(&SourceBatch::new(cl, vec![net_rec], true, AT + 60), &ctx(1));
    let sources: Vec<String> = feed
        .status_with_discovery(true, 1, true)
        .batches
        .into_iter()
        .map(|b| b.source)
        .collect();
    assert!(sources.contains(&"cluster".to_owned()), "{sources:?}");
    assert!(
        sources.contains(&"cluster#networks".to_owned()),
        "{sources:?}"
    );
}

/// REQ: DSC-918 (A1 AC 9) — 4,096 changed port records + 4,096 clients fit in the 4 MiB ring
/// and 8 MiB snapshot store with zero drops and zero 410s.
#[test]
fn dsc_918_a1_4096_ports_fit_in_default_ring_and_snapshot() {
    let (feed, mut p) = producer_at(4, 0, true);
    let origin = SourceId::named("snmp", "sw1");
    let src = origin.key();
    let mut records = Vec::with_capacity(TOPOLOGY_MAX_PORTS + 4_096);
    for i in 0..TOPOLOGY_MAX_PORTS {
        let mut r = Record::new(&src, &format!("{src}|sw1|if{}", i + 1), RecKind::Port, AT);
        r.text("owner", format!("{src}|sw1"))
            .text("port_id", format!("if{}", i + 1))
            .num("if_index", i64::try_from(i + 1).unwrap())
            .text("oper", "up")
            .num("speed_mbps", 1000)
            .bool_val("wan", false)
            .bool_val("uplink", false)
            .num("mac_count", 1)
            .num("wifi_mac_count", 0)
            .val(
                "port_macs",
                json!([{
                    "mac": format!("02:00:00:00:{:02x}:{:02x}", (i >> 8) & 0xff, i & 0xff),
                    "vlans": [10],
                    "randomised": false,
                    "is_infra": false
                }]),
            );
        records.push(r);
    }
    p.observe(
        &SourceBatch::new(origin.clone(), records, true, AT),
        &ctx(0),
    );
    let st_after_ports = feed.status_with_discovery(true, 0, true);
    assert_eq!(
        st_after_ports.dropped, 0,
        "all 4,096 ports must fit in 4 MiB ring"
    );
    assert_eq!(st_after_ports.untracked, 0);
    assert_eq!(st_after_ports.port_records, TOPOLOGY_MAX_PORTS as u64);
    let cursor_ports = cursor(epoch_of(&feed, 0), 0);
    let items = read_all(&feed, &cursor_ports, 0);
    assert_eq!(items.len(), TOPOLOGY_MAX_PORTS);
    // Bulk port_macs/neighbours must be omitted from port raw.
    assert!(items[0]["raw"].get("port_macs").is_none());

    // Now add 4,096 client devices in a separate batch (simulating after the 60 s pull).
    let dev_origin = SourceId::named("unifi", "udm").with_feed("devices");
    let dev_src = dev_origin.key();
    let mut clients = Vec::with_capacity(4_096);
    for i in 0..4_096u32 {
        let m = format!("02:01:00:00:{:02x}:{:02x}", (i >> 8) & 0xff, i & 0xff);
        let mut r = Record::new(&dev_src, &m, RecKind::Device, AT + 60);
        r.text("mac", m).list(
            "addresses",
            vec![format!("10.20.{}.{}", (i >> 8) & 0xff, i & 0xff)],
        );
        clients.push(r);
    }
    p.observe(
        &SourceBatch::new(dev_origin, clients, true, AT + 60),
        &ctx(0),
    );
    let st_final = feed.status_with_discovery(true, 0, true);
    assert_eq!(
        st_final.untracked, 0,
        "4,096 ports + 4,096 clients fit in 8 MiB snapshot"
    );
    assert_eq!(st_final.records, (TOPOLOGY_MAX_PORTS + 4_096) as u64);
    assert_eq!(st_final.port_records, TOPOLOGY_MAX_PORTS as u64);
}

/// Collects every JSON path (array indices normalized to `[]`) whose string value or key contains `needle`.
fn find_marker_paths(v: &Value, path: &str, needle: &str, out: &mut Vec<String>) {
    match v {
        Value::String(s) => {
            if s.contains(needle) {
                out.push(path.to_owned());
            }
        }
        Value::Array(a) => {
            let next = format!("{path}[]");
            for x in a {
                find_marker_paths(x, &next, needle, out);
            }
        }
        Value::Object(m) => {
            for (k, x) in m {
                let next = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                if k.contains(needle) {
                    out.push(format!("{next} (key)"));
                }
                find_marker_paths(x, &next, needle, out);
            }
        }
        _ => {}
    }
}

/// REQ: DSC-918 (A3 Node AC 4, design section 4.2) — exact two-run level-1 canary test across
/// both feed pages and `feed.snapshot(...)`:
/// - Run 1 (shapes): `CANARY-<field>` in free-text fields, legal-shape values in clear-by-shape
///   fields, and `TRUSTED-<field>` in by-trust fields (`model`, `serial`, `firmware`, `role`,
///   UniFi `_id`). Zero `CANARY-` may appear; `TRUSTED-` may appear ONLY in the section 4.2 allowlist.
/// - Run 2 (free text in clear fields): `CANARY-<field>` in every clear-by-shape field. Zero
///   `CANARY-` may appear in feed pages or snapshot.
#[test]
fn dsc_918_a3_node_level_1_canary_and_clear_fields() {
    let _key = crate::privacy::test_key_lock();
    let snap_req = FeedRequest {
        after: None,
        limit: 500,
        max_bytes: 1 << 20,
        min_level: 1,
        by: "test".into(),
    };

    // Run 1: shapes + by-trust fields.
    let (feed1, mut p1) = producer_at(4, 1, true);
    let origin1 = SourceId::named("unifi", "CANARY-router").with_feed("devices");
    let trusted_id = "TRUSTED-id";
    let topo1 = TopologyFacts {
        devices: vec![DeviceFact {
            device_key: trusted_id.into(),
            primary_mac: Some([0xaa, 0xbb, 0xcc, 0, 0, 1]),
            macs: vec![[0xaa, 0xbb, 0xcc, 0, 0, 1]],
            bssids: vec![[0xaa, 0xbb, 0xcc, 0, 0, 9]],
            addresses: vec!["192.0.2.1".parse().unwrap()],
            sys_name: Some("CANARY-sys_name".into()),
            model: Some("TRUSTED-model".into()),
            role: Some("TRUSTED-role".into()),
        }],
        ports: vec![PortFact {
            device_key: trusted_id.into(),
            port_id: "port3".into(),
            port_index: 3,
            if_index: Some(3),
            if_name: Some("CANARY-if_name".into()),
            alias: Some("CANARY-alias".into()),
            mac: Some([0xaa, 0xbb, 0xcc, 0, 0, 3]),
            oper: Some("up"),
            speed_mbps: Some(1000),
            wan: false,
            uplink: true,
            uplink_reason: Some("lldp_infra"),
            mac_count: 2,
            wifi_mac_count: 1,
            port_macs: vec![PortMacFact {
                mac: [0x02, 0xca, 0x4e, 0, 0, 5],
                vlans: vec![20],
                randomised: true,
                is_infra: false,
            }],
            neighbours: vec![NeighbourFact {
                mac: Some([0xaa, 0xbb, 0xcc, 0, 0, 2]),
                address: Some("192.0.2.2".parse().unwrap()),
                chassis_name: Some("CANARY-chassis_name".into()),
                sys_name: Some("CANARY-n_sys_name".into()),
                remote_port: Some("CANARY-remote_port".into()),
                remote_port_subtype: Some(5),
                alias: Some("CANARY-n_alias".into()),
            }],
        }],
        drops: TopologyDrops::default(),
    };
    let mut infra_obs = crate::discovery::inventory::Observation::new(
        crate::discovery::inventory::Source::Router,
        NOW,
    );
    infra_obs.mac = Some([0xaa, 0xbb, 0xcc, 0, 0, 1]);
    infra_obs.name = Some((
        crate::discovery::inventory::NameKind::RouterAlias,
        "CANARY-dev_name".into(),
    ));
    {
        let h = infra_obs.hint_mut();
        h.device_key = Some(trusted_id.into());
        h.serial = Some("TRUSTED-serial".into());
        h.model = Some("TRUSTED-model".into());
        h.role = Some("TRUSTED-role".into());
        h.firmware = Some("TRUSTED-firmware".into());
    }
    let mut client = crate::discovery::inventory::Observation::new(
        crate::discovery::inventory::Source::Router,
        NOW,
    );
    client.mac = Some([0x02, 0xca, 0x4e, 0, 0, 5]);
    client.name = Some((
        crate::discovery::inventory::NameKind::RouterAlias,
        "CANARY-client_name".into(),
    ));
    client.ap = Some("CANARY-ap".into());
    client.port = Some("CANARY-port_label".into());
    {
        let h = client.hint_mut();
        h.ap_mac = Some("aa:bb:cc:00:00:09".into());
        h.ssid = Some("CANARY-ssid".into());
        h.band = Some("5ghz".into());
        h.arp_owner = Some(trusted_id.into());
        h.arp_if_index = Some(3);
        h.port_ref = Some((trusted_id.into(), "port3".into()));
    }
    let batch1 =
        batch_from_observations_with_topology(&[infra_obs, client], Some(&topo1), origin1, AT);
    p1.observe(&batch1, &ctx(1));

    let pages1 = read_all(&feed1, &cursor(epoch_of(&feed1, 1), 0), 1);
    let snap1 = feed1.snapshot(&snap_req, 1).unwrap().items;
    let allowed_trusted: &[&str] = &[
        "model",
        "serials[].value",
        "firmware",
        "device_type",
        "stable_keys[].value",
        "source_record_id",
        "parent.source_record_id",
        "raw.model",
        "raw.serial",
        "raw.firmware",
        "raw.role",
        "raw.device_key",
        "raw.owner",
        "raw.attached_owner",
        "raw.arp_owner",
        "attrs.arp_owner",
    ];
    for (label, items) in [("pages", &pages1), ("snapshot", &snap1)] {
        let dumped = serde_json::to_string(items).unwrap();
        assert!(
            !dumped.to_ascii_lowercase().contains("canary-"),
            "Run 1 ({label}) leaked CANARY-: {dumped}"
        );
        assert!(
            dumped.contains("TRUSTED-"),
            "Run 1 ({label}) should exercise by-trust fields"
        );
        let mut trusted_paths = Vec::new();
        for item in items {
            find_marker_paths(item, "", "TRUSTED-", &mut trusted_paths);
        }
        for path in trusted_paths {
            assert!(
                allowed_trusted.contains(&path.as_str()),
                "Run 1 ({label}) leaked TRUSTED- at unexpected path {path}"
            );
        }
        let port = items
            .iter()
            .find(|i| i["ci_category"] == "interface")
            .unwrap();
        assert_eq!(port["port"], "port3");
        assert_eq!(port["attrs"]["if_index"], 3);
        assert_eq!(port["attrs"]["oper"], "up");
        assert_eq!(port["attrs"]["speed_mbps"], 1000);
        assert_eq!(port["attrs"]["uplink"], true);
        assert_eq!(port["attrs"]["wan"], false);
        assert_eq!(port["attrs"]["mac_count"], 2);
        assert_eq!(port["attrs"]["wifi_mac_count"], 1);
        assert_eq!(port["attrs"]["port_macs"][0]["vlans"], json!([20]));
    }

    // Run 2: free text `CANARY-<field>` in every clear-by-shape field.
    let (feed2, mut p2) = producer_at(4, 1, true);
    let origin2 = SourceId::named("unifi", "udm").with_feed("devices");
    let src2 = origin2.key();
    let mut bad_dev = Record::new(&src2, "02:00:00:00:00:91", RecKind::Device, AT);
    bad_dev
        .text("mac", "CANARY-mac")
        .list("addresses", vec!["CANARY-addresses".into()])
        .list("bssids", vec!["CANARY-bssids".into()])
        .text("ap_mac", "CANARY-ap_mac")
        .text("band", "CANARY-band")
        .text("attached_port", "CANARY-attached_port")
        .text("attached_owner", format!("{src2}|sw1"))
        .text("arp_owner", "CANARY-arp_owner")
        .text("arp_if_index", "CANARY-arp_if_index");
    let mut bad_port = Record::new(
        &src2,
        &format!("{src2}|sw1|CANARY-port_id"),
        RecKind::Port,
        AT,
    );
    bad_port
        .text("owner", format!("{src2}|sw1"))
        .text("port_id", "CANARY-port_id")
        .text("mac", "CANARY-mac")
        .text("if_index", "CANARY-if_index")
        .text("speed_mbps", "CANARY-speed_mbps")
        .text("mac_count", "CANARY-mac_count")
        .text("wifi_mac_count", "CANARY-wifi_mac_count")
        .list("vlans", vec!["CANARY-vlans".into()])
        .text("wan", "CANARY-wan")
        .text("uplink", "CANARY-uplink")
        .text("randomised", "CANARY-randomised")
        .text("is_infra", "CANARY-is_infra")
        .text("oper", "CANARY-oper")
        .text("uplink_reason", "CANARY-uplink_reason")
        .text("remote_port", "CANARY-remote_port")
        .text("remote_port_subtype", "CANARY-remote_port_subtype")
        .val(
            "port_macs",
            json!([{
                "mac": "CANARY-mac",
                "vlans": ["CANARY-vlans"],
                "randomised": "CANARY-randomised",
                "is_infra": "CANARY-is_infra"
            }]),
        )
        .val(
            "neighbours",
            json!([{
                "mac": "CANARY-mac",
                "address": "CANARY-address",
                "remote_port": "CANARY-remote_port",
                "remote_port_subtype": "CANARY-remote_port_subtype"
            }]),
        );
    p2.observe(
        &SourceBatch::new(origin2, vec![bad_dev, bad_port], true, AT),
        &ctx(1),
    );
    let pages2 = read_all(&feed2, &cursor(epoch_of(&feed2, 1), 0), 1);
    let snap2 = feed2.snapshot(&snap_req, 1).unwrap().items;
    assert_eq!(pages2.len(), 2);
    assert_eq!(snap2.len(), 2);
    for (label, items) in [("pages", &pages2), ("snapshot", &snap2)] {
        let dumped = serde_json::to_string(items).unwrap();
        assert!(
            !dumped.to_ascii_lowercase().contains("canary-"),
            "Run 2 ({label}) leaked CANARY-: {dumped}"
        );
    }
}

/// REQ: DSC-918 (A3 Node AC 5) — SNMP and UniFi ports whose `ifName`/`ifAlias`/`name` carry
/// canaries leave no trace in `source_record_id`, `parent.source_record_id`, `port`, `raw.port_id`,
/// `raw.attached_port`, `stable_keys`, or `raw.key` at level 0 or 1; at level 0 they appear ONLY in
/// `if_name` and `alias`, and at level 1 zero canaries appear anywhere in pages or snapshot.
#[test]
fn dsc_918_port_canary_levels_0_and_1() {
    let _key = crate::privacy::test_key_lock();
    let run = |level: u8| {
        let (feed, mut p) = producer_at(4, level, true);
        let snmp_origin = SourceId::named("snmp", "sw1");
        let snmp_topo = TopologyFacts {
            devices: Vec::new(),
            ports: vec![PortFact {
                device_key: "sw1".into(),
                port_id: "if5".into(),
                port_index: 5,
                if_index: Some(5),
                if_name: Some("CANARY-SNMP-IFNAME".into()),
                alias: Some("CANARY-SNMP-ALIAS".into()),
                oper: Some("up"),
                ..PortFact::default()
            }],
            drops: TopologyDrops::default(),
        };
        let mut snmp_client = crate::discovery::inventory::Observation::new(
            crate::discovery::inventory::Source::Snmp,
            NOW,
        );
        snmp_client.mac = Some([0x02, 0, 0, 0, 0, 0x51]);
        snmp_client.hint_mut().port_ref = Some(("sw1".into(), "if5".into()));
        p.observe(
            &batch_from_observations_with_topology(
                &[snmp_client],
                Some(&snmp_topo),
                snmp_origin,
                AT,
            ),
            &ctx(level),
        );

        let unifi_json = json!({ "data": [{
            "_id": "u1", "mac": "aa:bb:cc:00:00:01", "ip": "192.0.2.10",
            "name": "sw-unifi", "type": "usw",
            "port_table": [{
                "port_idx": 3, "ifname": "CANARY-UNIFI-IFNAME", "name": "CANARY-UNIFI-ALIAS",
                "up": true, "mac_table": [{ "mac": "02:00:00:00:00:52", "vlan": 10 }]
            }]
        }]});
        let parsed = devices_with_topology(
            &unifi_json,
            "udm",
            NOW,
            true,
            &HashSet::new(),
            &HashSet::new(),
        );
        p.observe(
            &batch_from_observations_with_topology(
                &parsed.observations,
                parsed.topology.as_ref(),
                SourceId::named("unifi", "udm").with_feed("devices"),
                AT,
            ),
            &ctx(level),
        );

        let pages = read_all(&feed, &cursor(epoch_of(&feed, level), 0), level);
        let snap = feed
            .snapshot(
                &FeedRequest {
                    after: None,
                    limit: 500,
                    max_bytes: 1 << 20,
                    min_level: level,
                    by: "test".into(),
                },
                level,
            )
            .unwrap()
            .items;
        (pages, snap)
    };

    let (l0_pages, l0_snap) = run(0);
    let allowed_l0: &[&str] = &["attrs.if_name", "attrs.alias", "raw.if_name", "raw.alias"];
    let forbidden_l0 = [
        "source_record_id",
        "parent.source_record_id",
        "port",
        "raw.port_id",
        "raw.attached_port",
        "stable_keys[].value",
        "raw.key",
    ];
    for (label, items) in [("l0_pages", &l0_pages), ("l0_snap", &l0_snap)] {
        let mut paths = Vec::new();
        for item in items {
            // Walk structured fields case-insensitively.
            fn walk_ci(v: &Value, path: &str, out: &mut Vec<String>) {
                match v {
                    Value::String(s) if s.to_ascii_lowercase().contains("canary-") => {
                        out.push(path.to_owned());
                    }
                    Value::Array(a) => {
                        let next = format!("{path}[]");
                        for x in a {
                            walk_ci(x, &next, out);
                        }
                    }
                    Value::Object(m) => {
                        for (k, x) in m {
                            let next = if path.is_empty() {
                                k.clone()
                            } else {
                                format!("{path}.{k}")
                            };
                            walk_ci(x, &next, out);
                        }
                    }
                    _ => {}
                }
            }
            walk_ci(item, "", &mut paths);
        }
        assert!(
            !paths.is_empty(),
            "{label} should contain port if_name/alias canaries"
        );
        for p in &paths {
            assert!(
                !forbidden_l0.contains(&p.as_str()),
                "{label} leaked port canary into {p}"
            );
            assert!(
                allowed_l0.contains(&p.as_str()),
                "{label} placed port canary outside if_name/alias: {p}"
            );
        }
    }

    let (l1_pages, l1_snap) = run(1);
    for (label, items) in [("l1_pages", &l1_pages), ("l1_snap", &l1_snap)] {
        let dumped = serde_json::to_string(items).unwrap();
        assert!(
            !dumped.to_ascii_lowercase().contains("canary-"),
            "{label} leaked port canary at level 1: {dumped}"
        );
    }
}

/// REQ: DSC-918, DSC-004 (T38.11 AC 2) — SNMP and UniFi health samples are extracted even when
/// `collect_topology` (the feed) is false, and the store clears when discovery stops or privacy
/// level rises to 2 or 3.
#[test]
fn dsc_918_t38_11_filled_with_feed_off_and_empty_with_discovery_off() {
    use crate::discovery::health_store::{HealthDeviceSample, HealthPortSample, HealthStore};
    use crate::discovery::reads::{devices_with_topology, wifi_health_from_sta};
    use crate::discovery::runtime::{Own, Runtime};
    use crate::discovery::snmp_tables::{Context, InfraSet, Row, interpret};
    use wrendns_config::Config;

    let at: u64 = 1_700_000_000;
    let rows = vec![Row::Iface {
        index: 7,
        name: "ge-0/0/7".to_owned(),
        descr: "uplink".to_owned(),
        alias: String::new(),
        mac: Some(crate::discovery::snmp_tables::Mac([0x02, 0, 0, 0, 0, 7])),
        oper: Some(1),
        speed_mbps: Some(1_000),
    }];
    let empty_wifi = std::collections::HashSet::new();
    let empty_infra = std::collections::HashSet::new();
    let snmp_out = interpret(
        &rows,
        &Context {
            agent: "sw-feed-off",
            subnets: &[],
            infra: &InfraSet::default(),
            now: at,
            collect_topology: false,
            wifi_macs: &empty_wifi,
        },
    );
    assert!(snmp_out.topology.is_none());
    assert_eq!(snmp_out.health.devices.len(), 1);
    assert_eq!(snmp_out.health.ports.len(), 1);
    assert_eq!(snmp_out.health.ports[0].port_id, "if7");
    assert_eq!(snmp_out.health.ports[0].oper, Some("up"));

    let unifi = json!({
        "data": [{
            "mac": "02:00:00:aa:00:01",
            "name": "ap-hall",
            "system-stats": { "cpu": "18.5", "mem": "42.0" },
            "general_temperature": 51.2,
            "port_table": [{
                "port_idx": 1,
                "up": true,
                "speed": 2500,
                "full_duplex": true
            }]
        }]
    });
    let dev = devices_with_topology(&unifi, "udm", at, false, &empty_infra, &empty_wifi);
    assert!(dev.topology.is_none());
    assert_eq!(dev.health_devices.len(), 1);
    assert_eq!(dev.health_devices[0].cpu_pct, Some(18.5));
    assert_eq!(dev.health_devices[0].mem_pct, Some(42.0));
    assert_eq!(dev.health_devices[0].temp_c, Some(51.2));
    assert_eq!(dev.health_ports.len(), 1);
    assert_eq!(dev.health_ports[0].port_id, "port1");
    assert_eq!(dev.health_ports[0].full_duplex, Some(true));

    let sta = json!({
        "data": [{
            "mac": "02:00:00:bb:00:01",
            "ap_mac": "02:00:00:aa:00:01",
            "is_wired": false,
            "signal": -79,
            "channel": 44
        }]
    });
    let wifi = wifi_health_from_sta(&sta);
    assert_eq!(wifi.len(), 1);
    assert_eq!(wifi[0].signal_dbm, Some(-79));
    assert_eq!(wifi[0].channel, Some(44));

    let store = HealthStore::default();
    store.record_source_poll(
        &SourceId::named("snmp", "sw-feed-off"),
        &snmp_out.health.devices,
        &snmp_out.health.ports,
        at,
    );
    store.record_wifi_samples(&wifi, at);
    let snap = store.snapshot_discovery(true, Some("node-a".to_owned()), 0, at);
    assert_eq!(snap.device_count, 1);
    assert_eq!(snap.port_count, 1);
    assert_eq!(snap.wifi_count, 1);
    assert_eq!(snap.weak_signal_count, 1);

    // Turning discovery off via Runtime::reconcile clears the health store.
    let rt = Runtime::default();
    rt.health().record_source_poll(
        &SourceId::named("snmp", "sw-a"),
        &[HealthDeviceSample {
            device_id: "device".to_owned(),
            ..HealthDeviceSample::default()
        }],
        &[HealthPortSample {
            device_id: "device".to_owned(),
            port_id: "if1".to_owned(),
            oper: Some("up"),
            speed_mbps: Some(1_000),
            full_duplex: Some(true),
            ..HealthPortSample::default()
        }],
        at,
    );
    assert_eq!(
        rt.health()
            .snapshot_discovery(true, None, 0, at)
            .device_count,
        1
    );
    let tmp = tempfile::tempdir().unwrap();
    let cfg = Config::default();
    let own = Own {
        node_id: "n1".to_owned(),
        name: "n1".to_owned(),
        primary: true,
        ephemeral: false,
        witness: false,
    };
    rt.reconcile(
        rt.next_generation(),
        &cfg,
        tmp.path(),
        &own,
        None,
        None,
        None,
    );
    let after = rt.discovery_health(0, "n1");
    assert!(!after.enabled);
    assert_eq!(after.device_count, 0);
    assert_eq!(
        rt.health()
            .snapshot_discovery(true, None, 0, at)
            .device_count,
        0
    );
}

/// REQ: DSC-918, DSC-004 (T38.11 AC 3 / A3 node AC 6) — level 1 hashes configured source names
/// and malformed port IDs while keeping `if<n>`/`port<n>` clear; levels 2 and 3 refuse with 422
/// `privacy_level` on the live route and return empty on `discovery_health`.
#[test]
fn dsc_918_t38_11_live_route_level_1_hashing_and_level_2_3_refusal() {
    use crate::discovery::health_store::{HealthDeviceSample, HealthPortSample, HealthStore};
    use wrendns_api::observations_api::FeedRequest;
    use wrendns_api::problem::Code;

    let at: u64 = 1_700_000_000;
    let store = HealthStore::default();
    let src = SourceId::named("snmp", "CANARY-SW");
    store.record_source_poll(
        &src,
        &[HealthDeviceSample {
            device_id: "device".to_owned(),
            cpu_pct: Some(5.0),
            mem_pct: Some(30.0),
            temp_c: Some(41.0),
            ..HealthDeviceSample::default()
        }],
        &[
            HealthPortSample {
                device_id: "device".to_owned(),
                port_id: "if12".to_owned(),
                oper: Some("up"),
                speed_mbps: Some(1_000),
                full_duplex: Some(true),
                ..HealthPortSample::default()
            },
            HealthPortSample {
                device_id: "device".to_owned(),
                port_id: "CANARY-PORT".to_owned(),
                oper: Some("down"),
                speed_mbps: Some(100),
                full_duplex: Some(false),
                ..HealthPortSample::default()
            },
        ],
        at,
    );

    let live1 = store.snapshot_live("node-1".to_owned(), "0000000000000001".to_owned(), 1, at);
    let dumped = serde_json::to_string(&live1).unwrap();
    assert!(!dumped.contains("CANARY-SW"), "{dumped}");
    assert!(!dumped.contains("CANARY-PORT"), "{dumped}");
    assert_eq!(live1.devices.len(), 1);
    assert!(live1.devices[0].device_key.ends_with("|device"));
    let port_ids: Vec<&str> = live1.ports.iter().map(|p| p.port_id.as_str()).collect();
    assert!(port_ids.contains(&"if12"), "{port_ids:?}");
    assert!(!port_ids.contains(&"CANARY-PORT"), "{port_ids:?}");

    // Feed check_live refuses levels 2 and 3 with 422 privacy_level even when stopped.
    let (feed, _) = producer_at(4, 1, true);
    let req = FeedRequest {
        after: None,
        limit: 500,
        max_bytes: 1 << 20,
        by: "companion".to_owned(),
        min_level: 0,
    };
    assert!(feed.check_live(&req, 1).is_ok());
    for lvl in [2u8, 3u8] {
        let err = feed.check_live(&req, lvl).unwrap_err();
        assert_eq!(err.status, 422, "level {lvl}");
        assert_eq!(err.code, Code::PrivacyLevel, "level {lvl}");
        let empty = store.snapshot_discovery(true, None, lvl, at);
        assert_eq!(empty.device_count, 0);
        assert_eq!(empty.devices, []);
        assert_eq!(empty.ports, []);
        assert_eq!(empty.wifi, []);
    }
}
