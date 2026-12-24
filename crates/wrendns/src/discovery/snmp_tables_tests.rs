//! Tests of what a poll's rows mean (DSC-004, ADR-908, ADR-910): the FDB ID to VLAN ID map, the
//! uplink rule, LLDP neighbours, the ARP subnet filter, and the merge into the inventory.

#![allow(
    clippy::assert_is_empty,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::net::IpAddr;

use wrendns_config::SnmpTable;

use super::super::inventory::{Inventory, Key};
use super::super::snmp_fixtures::{Clock, FakeMib, GATEWAY, SWITCH};
use super::super::snmp_job::{AuthSpec, Secret, SnmpRequest};
use super::super::snmp_poll;
use super::*;

const NOW: u64 = 1_800_000_000;

fn rows_of(text: &str, tables: &[SnmpTable]) -> Vec<Row> {
    let clock = Clock::new();
    let mut mib = FakeMib::from_walk(text, &clock);
    let req = SnmpRequest {
        agent: "a".into(),
        address: Ipv4Addr::new(10, 0, 0, 1),
        port: 161,
        auth: AuthSpec::V2c {
            community: Secret::new(b"c".to_vec()),
        },
        tables: tables.to_vec(),
        max_repetitions: 10,
        known: None,
    };
    snmp_poll::run(&mut mib, &mut clock.clone(), &req, false).rows
}

const ALL: [SnmpTable; 4] = [
    SnmpTable::Arp,
    SnmpTable::Ifmib,
    SnmpTable::Bridge,
    SnmpTable::Lldp,
];

fn subnets() -> Vec<Ipv4Subnet> {
    ["10.0.10.0/24", "192.168.20.0/24"]
        .iter()
        .map(|s| Ipv4Subnet::parse(s).unwrap())
        .collect()
}

static EMPTY_WIFI: std::sync::LazyLock<std::collections::HashSet<Mac>> =
    std::sync::LazyLock::new(std::collections::HashSet::new);

fn cx<'a>(agent: &'a str, subnets: &'a [Ipv4Subnet], infra: &'a InfraSet) -> Context<'a> {
    Context {
        agent,
        subnets,
        infra,
        now: NOW,
        collect_topology: false,
        wifi_macs: &EMPTY_WIFI,
    }
}

fn mac_of(m: &str) -> [u8; 6] {
    parse_mac(m).unwrap()
}

fn find<'a>(o: &'a Outcome, mac: &str) -> Vec<&'a Observation> {
    o.observations
        .iter()
        .filter(|x| x.mac == Some(mac_of(mac)))
        .collect()
}

/// REQ: DSC-004 (`dsc_004_bridge_ports_per_vlan`) — a forwarding entry's FDB ID is mapped to a VLAN
/// ID through the VLAN table (here FDB 2 is VLAN 10 and FDB 3 is VLAN 20: an FDB ID is not a VLAN
/// ID), and its bridge port is mapped to an interface index (`if<index>`). Without the VLAN table
/// the VLAN is left unknown, never guessed from the FDB ID.
#[test]
fn dsc_004_bridge_ports_per_vlan() {
    let rows = rows_of(SWITCH, &ALL);
    let infra = InfraSet::default();
    let sn = subnets();
    let o = interpret(&rows, &cx("sw1", &sn, &infra));
    let a = find(&o, "3c:22:fb:01:00:01");
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].vlan, Some(10), "FDB 2 is VLAN 10");
    assert_eq!(
        a[0].port.as_deref(),
        Some("sw1 if3"),
        "port 3, identified by ifIndex"
    );
    let b = find(&o, "3c:22:fb:01:00:3c");
    assert_eq!(b[0].vlan, Some(20), "FDB 3 is VLAN 20");
    assert_eq!(b[0].port.as_deref(), Some("sw1 if9"));
    assert_eq!(
        o.counts.fdb_located,
        4 + 2,
        "four access MACs and the two on port 23"
    );

    // Without dot1qVlanCurrentTable the VLAN is unknown.
    let no_vlans: Vec<Row> = rows
        .iter()
        .filter(|r| !matches!(r, Row::VlanFdb { .. }))
        .cloned()
        .collect();
    let o = interpret(&no_vlans, &cx("sw1", &sn, &infra));
    assert_eq!(find(&o, "3c:22:fb:01:00:01")[0].vlan, None);
    // Without dot1dBasePortIfIndex the port is named by its bridge port number (`port<idx>`).
    let no_ports: Vec<Row> = rows
        .iter()
        .filter(|r| !matches!(r, Row::PortIf { .. }))
        .cloned()
        .collect();
    let o = interpret(&no_ports, &cx("sw1", &sn, &infra));
    assert_eq!(
        find(&o, "3c:22:fb:01:00:01")[0].port.as_deref(),
        Some("sw1 port3")
    );
}

/// REQ: DSC-004 (`dsc_004_uplink_ports_give_no_location`) — a port with more than 8 learned MACs, or
/// whose LLDP neighbour is a listed agent or a UniFi device, gives its MACs no location.
#[test]
fn dsc_004_uplink_ports_give_no_location() {
    let rows = rows_of(SWITCH, &ALL);
    let sn = subnets();
    // Port 24 has 12 learned MACs: an uplink on size alone.
    let none = InfraSet::default();
    let o = interpret(&rows, &cx("sw1", &sn, &none));
    for k in 11..=22 {
        let mac = format!("3c:22:fb:01:00:{k:02x}");
        assert!(find(&o, &mac).is_empty(), "{mac} was learned on the uplink");
    }
    assert_eq!(o.counts.fdb_uplink, 12);
    assert_eq!(o.counts.uplink_ports, 1);
    // Port 23 has two MACs and a neighbour nobody listed: a normal port.
    assert_eq!(find(&o, "3c:22:fb:01:00:1e").len(), 1);

    // The neighbour on port 23 is the gateway, found by its chassis MAC (a listed agent's own
    // interface MAC) ...
    let mut by_mac = InfraSet::default();
    by_mac.macs.insert(Mac(mac_of("70:a7:41:aa:00:01")));
    let o = interpret(&rows, &cx("sw1", &sn, &by_mac));
    assert!(
        find(&o, "3c:22:fb:01:00:1e").is_empty(),
        "port 23 is an uplink now"
    );
    assert!(find(&o, "3c:22:fb:01:00:1f").is_empty());
    assert_eq!(o.counts.uplink_ports, 2);
    // ... or by name ...
    let mut by_name = InfraSet::default();
    by_name.names.insert("unifi-gateway".to_owned());
    assert!(
        find(
            &interpret(&rows, &cx("sw1", &sn, &by_name)),
            "3c:22:fb:01:00:1e"
        )
        .is_empty()
    );
    // ... or as a UniFi device.
    let mut unifi = InfraSet::default();
    unifi.unifi_macs.insert(Mac(mac_of("70:a7:41:aa:00:01")));
    assert!(
        find(
            &interpret(&rows, &cx("sw1", &sn, &unifi)),
            "3c:22:fb:01:00:1e"
        )
        .is_empty()
    );
    // The access ports keep their location in every case.
    assert_eq!(find(&o, "3c:22:fb:01:00:01").len(), 1);
}

/// REQ: DSC-004 — exactly 8 learned MACs on a port is not an uplink; 9 is.
#[test]
fn dsc_004_uplink_limit_is_more_than_eight() {
    let fdb = |n: u32, port: u32| -> Vec<Row> {
        (0..n)
            .map(|i| Row::Fdb {
                mac: Mac([0x3c, 0x22, 0xfb, 0, 0, u8::try_from(i + 1).unwrap()]),
                port,
                fdb: None,
                status: Some(3),
            })
            .collect()
    };
    let infra = InfraSet::default();
    let o = interpret(&fdb(8, 1), &cx("sw", &[], &infra));
    assert_eq!((o.counts.fdb_located, o.counts.uplink_ports), (8, 0));
    let o = interpret(&fdb(9, 1), &cx("sw", &[], &infra));
    assert_eq!((o.counts.fdb_located, o.counts.uplink_ports), (0, 1));
}

/// REQ: DSC-004 — only learned entries give a location, and never the agent's own MAC.
#[test]
fn dsc_004_fdb_status_and_own_mac() {
    let rows = rows_of(SWITCH, &ALL);
    let infra = InfraSet::default();
    let o = interpret(&rows, &cx("sw1", &[], &infra));
    // The management entry (status 5) and the switch's own MAC (status 4) give nothing.
    assert!(find(&o, "3c:22:fb:01:00:63").is_empty());
    assert!(find(&o, "94:60:d5:bb:00:01").is_empty());
    assert_eq!(o.counts.fdb_skipped, 2);
}

/// REQ: DSC-004 (`dsc_004_lldp_neighbors`) — an LLDP neighbour whose chassis ID is a MAC becomes a
/// device with its system name and the port it hangs off; one whose chassis ID is not a MAC is
/// counted and left out; a port keeps at most four.
#[test]
fn dsc_004_lldp_neighbors() {
    let rows = rows_of(SWITCH, &ALL);
    let infra = InfraSet::default();
    let o = interpret(&rows, &cx("sw1", &[], &infra));
    let ap = find(&o, "b4:fb:e4:10:20:30");
    assert_eq!(ap.len(), 1);
    assert_eq!(ap[0].name.as_ref().map(|n| n.1.as_str()), Some("ap-lobby"));
    assert_eq!(ap[0].lldp, ["sw1 Port 5"]);
    assert_eq!(ap[0].source, Source::Snmp);
    assert!(ap[0].ip.is_none(), "LLDP carries no address here");
    let gw = find(&o, "70:a7:41:aa:00:01");
    assert_eq!(gw[0].lldp, ["sw1 Port 23"]);
    assert_eq!(o.counts.lldp_merged, 2);
    assert_eq!(o.counts.lldp_no_mac, 1, "printer-x has a local chassis ID");

    // At most four neighbours per port.
    let many: Vec<Row> = (1..=6u8)
        .map(|i| Row::Lldp {
            port: 7,
            chassis: Some(Mac([0x02 + 8, 0, 0, 0, 0, i])),
            chassis_addr: None,
            chassis_name: String::new(),
            port_id: "x".into(),
            port_id_subtype: None,
            port_desc: String::new(),
            sys_name: format!("n{i}"),
            man_addr: None,
        })
        .collect();
    let o = interpret(&many, &cx("sw", &[], &infra));
    assert_eq!(o.counts.lldp_merged, 4);
}

/// REQ: DSC-004, ADR-910 — ARP entries become class 3 bindings inside the listed subnets only; the
/// rest are counted, not merged, and an address that names no host is never a binding.
#[test]
fn dsc_004_arp_is_filtered_to_the_listed_subnets() {
    let rows = rows_of(GATEWAY, &ALL);
    let infra = InfraSet::default();
    let sn = vec![Ipv4Subnet::parse("10.0.10.0/24").unwrap()];
    let o = interpret(&rows, &cx("gateway", &sn, &infra));
    // 52 hosts in 10.0.10.0/24; the 38 in 192.168.20.0/24 and the 10 incomplete (192.168.30.x,
    // skipped at parse) are not merged.
    assert_eq!(o.counts.arp_merged, 52);
    assert_eq!(o.counts.arp_outside_subnets, 38);
    let arp: Vec<&Observation> = o
        .observations
        .iter()
        .filter(|x| x.source == Source::SnmpArp && x.name.is_none())
        .collect();
    assert_eq!(arp.len(), 52);
    assert!(
        arp.iter().all(|x| x.source.is_current()),
        "class 3 is a current binding"
    );
    // With no subnet listed, nothing is merged (the neighbour table works the same way).
    let o = interpret(&rows, &cx("gateway", &[], &infra));
    assert_eq!(o.counts.arp_merged, 0);
    // Addresses that name no host and group MACs are refused.
    let odd = vec![
        Row::Arp {
            ip: Ipv4Addr::new(10, 0, 10, 255),
            mac: Mac([2, 0, 0, 0, 0, 1]),
            ifi: 1,
        },
        Row::Arp {
            ip: Ipv4Addr::new(10, 0, 10, 5),
            mac: Mac([0xff; 6]),
            ifi: 1,
        },
        Row::Arp {
            ip: Ipv4Addr::new(10, 0, 10, 6),
            mac: Mac([0; 6]),
            ifi: 1,
        },
    ];
    let o = interpret(&odd, &cx("g", &sn, &infra));
    assert_eq!(
        o.counts.arp_merged, 1,
        "only the .255 host address passes the host check"
    );
}

/// REQ: DSC-004 — the agent's own addresses come with its interface's MAC and its name; loopback
/// and addresses outside the listed subnets are left out. Its interface MACs are reported so
/// other agents' uplink rule can use them.
#[test]
fn dsc_004_the_agents_own_addresses() {
    let rows = rows_of(GATEWAY, &ALL);
    let infra = InfraSet::default();
    let o = interpret(&rows, &cx("gateway", &subnets(), &infra));
    let own: Vec<&Observation> = o
        .observations
        .iter()
        .filter(|x| x.name.as_ref().is_some_and(|n| n.1 == "gateway"))
        .collect();
    // 10.0.10.1 (br0) and 192.168.20.1 (br20); 192.168.30.1 is outside the listed subnets, and
    // 127.0.0.1 and 10.99.0.2 never are.
    assert_eq!(own.len(), 2, "{own:?}");
    assert!(
        own.iter()
            .all(|x| x.mac == Some(mac_of("70:a7:41:aa:00:01")))
    );
    assert_eq!(o.counts.own_merged, 2);
    assert!(o.own_macs.contains(&Mac(mac_of("70:a7:41:aa:00:01"))));
    assert!(o.own_macs.contains(&Mac(mac_of("70:a7:41:aa:00:02"))));
}

/// REQ: DSC-004, DSC-008 — a gateway's ARP and a switch's forwarding table merge into one device:
/// a class 3 binding for the address, and the VLAN, port and LLDP place from the switch.
#[test]
fn dsc_004_gateway_and_switch_merge_into_one_device() {
    let infra = InfraSet::default();
    let sn = subnets();
    let gw = interpret(&rows_of(GATEWAY, &ALL), &cx("gateway", &sn, &infra));
    let sw = interpret(&rows_of(SWITCH, &ALL), &cx("sw1", &sn, &infra));
    let mut inv = Inventory::new(NOW - 10 * 86_400);
    inv.apply(&gw.observations, NOW);
    inv.apply(&sw.observations, NOW);
    let e = inv.get(&Key::Mac(mac_of("3c:22:fb:01:00:01"))).unwrap();
    let cur = e.current().unwrap();
    assert_eq!(cur.ip, "10.0.10.10".parse::<IpAddr>().unwrap());
    assert_eq!(cur.source, Source::SnmpArp);
    assert!(e.snmp_eligible());
    assert_eq!(e.vlan, Some(10));
    assert_eq!(e.port.as_deref(), Some("sw1 if3"));
    assert!(e.sources & Source::SnmpArp.bit() != 0);
    assert!(
        e.sources & Source::Snmp.bit() != 0,
        "a location comes from SNMP"
    );
    // The AP only the switch's LLDP knows: an entry with a name and where it hangs, no address.
    let ap = inv.get(&Key::Mac(mac_of("b4:fb:e4:10:20:30"))).unwrap();
    assert_eq!(ap.names[0].label, "ap-lobby");
    assert_eq!(ap.lldp, ["sw1 Port 5"]);
    assert!(ap.addrs.is_empty());
    // A second sighting from the same agent replaces its earlier place (the neighbour moved).
    let moved = Observation {
        lldp: vec!["sw1 Port 7".to_owned()],
        ..Observation::new(Source::Snmp, NOW + 60)
    };
    let moved = Observation {
        mac: Some(mac_of("b4:fb:e4:10:20:30")),
        ..moved
    };
    inv.apply(&[moved], NOW + 60);
    let ap = inv.get(&Key::Mac(mac_of("b4:fb:e4:10:20:30"))).unwrap();
    assert_eq!(ap.lldp, ["sw1 Port 7"]);
}

/// REQ: DSC-015, ADR-908 — device text is cut and cleaned however it arrives (the SNMP rows carry
/// device-supplied names): a name with control characters and 300 bytes is bounded in the entry.
#[test]
fn dsc_015_snmp_text_is_bounded_in_the_inventory() {
    let mut o = Observation::new(Source::Snmp, NOW);
    o.mac = Some(mac_of("02:00:00:00:00:09"));
    o.name = Some((NameKind::Snmp, format!("sw\u{1b}[2J{}", "x".repeat(300))));
    o.port = Some(format!("p\n{}", "y".repeat(300)));
    o.lldp = vec![format!("a\u{7}{}", "z".repeat(300))];
    let mut inv = Inventory::new(NOW);
    inv.apply(&[o], NOW);
    let e = inv.get(&Key::Mac(mac_of("02:00:00:00:00:09"))).unwrap();
    for t in [
        e.names[0].label.as_str(),
        e.port.as_deref().unwrap(),
        e.lldp[0].as_str(),
    ] {
        assert!(t.len() <= 64 && !t.chars().any(char::is_control), "{t:?}");
    }
}

/// REQ: DSC-918, DSC-920 (`dsc_918_standalone_chassis_gives_identity_serial_and_asset_modules`,
/// T31.9d AC 1) — on a standalone switch, `chassis(3)` is identity-bearing, `module(9)` and other
/// components are asset-bearing, and `lldpLocChassisId` never sets `stack_id` without `stack(11)`.
#[test]
fn dsc_918_standalone_chassis_gives_identity_serial_and_asset_modules() {
    use super::super::snmp_fixtures::STANDALONE_SWITCH;
    use wrendns_observation::{Serial, SerialRank, SerialRole};

    let rows = rows_of(STANDALONE_SWITCH, &ALL);
    let subnets = [Ipv4Subnet::parse("10.0.10.0/24").unwrap()];
    let infra = InfraSet::default();
    let o = interpret(&rows, &cx("sw-standalone", &subnets, &infra));
    assert_eq!(o.counts.own_merged, 1);
    let agent = find(&o, "94:60:d5:cc:00:01");
    assert_eq!(agent.len(), 1);
    let h = agent[0].hint.as_ref().expect("agent hint");
    assert_eq!(h.serial.as_deref(), Some("FOC2410X001"));
    assert_eq!(h.stack_id, None);
    assert_eq!(
        h.serials,
        vec![
            Serial {
                value: "FOC2410X001".to_owned(),
                rank: SerialRank::Identity,
                role: SerialRole::Chassis,
            },
            Serial {
                value: "MOD2410A001".to_owned(),
                rank: SerialRank::Asset,
                role: SerialRole::Module,
            },
            Serial {
                value: "PSU2410P001".to_owned(),
                rank: SerialRank::Asset,
                role: SerialRole::Unknown,
            },
        ]
    );
}

/// REQ: DSC-918, DSC-920 (`dsc_918_stack_gives_stack_id_and_asset_member_and_module_serials`,
/// T31.9d AC 1) — on a stacked switch, `stack(11)` supplies `stack_id` and `Asset/Stack`,
/// member chassis (direct or via an intermediate `container(5)`) are `Asset/Member`, modules are
/// `Asset/Module`, and no serial is identity-bearing.
#[test]
fn dsc_918_stack_gives_stack_id_and_asset_member_and_module_serials() {
    use super::super::snmp_fixtures::STACKED_SWITCH;
    use wrendns_observation::{Serial, SerialRank, SerialRole};

    let rows = rows_of(STACKED_SWITCH, &ALL);
    let subnets = [Ipv4Subnet::parse("10.0.10.0/24").unwrap()];
    let infra = InfraSet::default();
    let o = interpret(&rows, &cx("sw-stack", &subnets, &infra));
    assert_eq!(o.counts.own_merged, 1);
    let agent = find(&o, "94:60:d5:dd:00:01");
    assert_eq!(agent.len(), 1);
    let h = agent[0].hint.as_ref().expect("agent hint");
    assert_eq!(h.serial, None);
    assert_eq!(h.stack_id.as_deref(), Some("STK2410S001"));
    assert_eq!(
        h.serials,
        vec![
            Serial {
                value: "STK2410S001".to_owned(),
                rank: SerialRank::Asset,
                role: SerialRole::Stack,
            },
            Serial {
                value: "FOC2410M001".to_owned(),
                rank: SerialRank::Asset,
                role: SerialRole::Member,
            },
            Serial {
                value: "FOC2410M002".to_owned(),
                rank: SerialRank::Asset,
                role: SerialRole::Member,
            },
            Serial {
                value: "MOD2410M101".to_owned(),
                rank: SerialRank::Asset,
                role: SerialRole::Module,
            },
            Serial {
                value: "MOD2410M201".to_owned(),
                rank: SerialRank::Asset,
                role: SerialRole::Module,
            },
        ]
    );
}

/// REQ: DSC-920 (`dsc_920_stack_without_serial_falls_back_to_lldp_local_chassis_mac`, T31.9d) —
/// a `stack(11)` entity with an empty or placeholder serial falls back to `lldpLocChassisId` MAC
/// (12 lower hex digits); virtual-router MACs and non-MAC subtypes are refused.
#[test]
fn dsc_920_stack_without_serial_falls_back_to_lldp_local_chassis_mac() {
    use wrendns_snmp::oid::Oid;
    use wrendns_snmp::pdu::{Value, VarBind};

    let infra = InfraSet::default();
    let subnets = [Ipv4Subnet::parse("10.0.10.0/24").unwrap()];
    let base_rows = |stack_serial: &str, chassis_mac: Mac| {
        vec![
            Row::Iface {
                index: 1,
                name: "gi1/0/1".into(),
                descr: String::new(),
                alias: String::new(),
                oper: Some(1),
                mac: Some(chassis_mac),
                speed_mbps: None,
            },
            Row::Own {
                ip: "10.0.10.20".parse().unwrap(),
                ifi: 1,
            },
            Row::Entity {
                index: 1,
                class: 11,
                contained_in: 0,
                serial: stack_serial.into(),
                model: String::new(),
            },
            Row::Entity {
                index: 2,
                class: 3,
                contained_in: 1,
                serial: "MEM2410A001".into(),
                model: String::new(),
            },
            Row::LldpLocChassis { mac: chassis_mac },
        ]
    };

    for blank in ["", "N/A"] {
        let o = interpret(
            &base_rows(blank, Mac([0x94, 0x60, 0xd5, 0xdd, 0x00, 0x01])),
            &cx("sw", &subnets, &infra),
        );
        let h = o.observations[0].hint.as_ref().unwrap();
        assert_eq!(
            h.stack_id.as_deref(),
            Some("9460d5dd0001"),
            "blank={blank:?}"
        );
        assert_eq!(h.serial, None);
    }

    // Virtual-router MAC (VRRP) is refused as stack_id.
    let o = interpret(
        &base_rows("", Mac([0x00, 0x00, 0x5e, 0x00, 0x01, 0x01])),
        &cx("sw", &subnets, &infra),
    );
    let h = o.observations[0].hint.as_ref().unwrap();
    assert_eq!(h.stack_id, None);

    // Non-MAC subtype (local = 7) emits no Row::LldpLocChassis and leaves stack_id None.
    let parsed = parse(
        AltId::LldpLocChassis,
        &[
            vec![VarBind {
                oid: Oid::parse("1.0.8802.1.1.2.1.3.1.0").unwrap(),
                value: Value::Integer(7),
            }],
            vec![VarBind {
                oid: Oid::parse("1.0.8802.1.1.2.1.3.2.0").unwrap(),
                value: Value::OctetString(b"local-chassis".to_vec()),
            }],
        ],
    );
    assert!(parsed.rows.is_empty());
    assert_eq!(parsed.skipped, 0);
}

/// REQ: DSC-920 (`dsc_920_multi_chassis_without_stack_entity_and_cycles_are_safe`, T31.9d) —
/// multiple distinct top-level chassis serials without a `stack(11)` entity degrade to
/// `Asset/Member`, cyclic `entPhysicalContainedIn` links terminate cleanly, and an agent with no
/// `own_merged` rows still emits one `Source::Snmp` observation with its serials and `stack_id`.
#[test]
fn dsc_920_multi_chassis_without_stack_entity_and_cycles_are_safe() {
    use wrendns_observation::{SerialRank, SerialRole};

    let infra = InfraSet::default();
    let rows = vec![
        Row::Entity {
            index: 1,
            class: 3,
            contained_in: 2,
            serial: "CHASSIS0001".into(),
            model: String::new(),
        },
        Row::Entity {
            index: 2,
            class: 3,
            contained_in: 1,
            serial: "CHASSIS0002".into(),
            model: String::new(),
        },
        Row::LldpLocChassis {
            mac: Mac([0x94, 0x60, 0xd5, 0xee, 0x00, 0x01]),
        },
    ];
    let o = interpret(&rows, &cx("sw-vc", &[], &infra));
    assert_eq!(o.counts.own_merged, 0);
    assert_eq!(o.observations.len(), 1);
    let obs = &o.observations[0];
    assert_eq!(obs.source, Source::Snmp);
    assert_eq!(obs.mac, Some([0x94, 0x60, 0xd5, 0xee, 0x00, 0x01]));
    let h = obs.hint.as_ref().unwrap();
    assert_eq!(h.serial, None);
    assert_eq!(h.stack_id, None);
    assert_eq!(h.serials.len(), 2);
    assert!(
        h.serials
            .iter()
            .all(|s| s.rank == SerialRank::Asset && s.role == SerialRole::Member)
    );
}

/// REQ: DSC-004 (T45.1) — IF-MIB counters prefer 64-bit `ifXTableCounters` and fall back to
/// 32-bit `ifTableCounters` when `ifHCInOctets` is absent.
#[test]
fn dsc_004_t45_1_if_counters_64bit_and_32bit_fallback() {
    let walk_hc = "\
.1.3.6.1.2.1.31.1.1.1.6.1 = Counter64: 5000000000
.1.3.6.1.2.1.31.1.1.1.10.1 = Counter64: 6000000000
.1.3.6.1.2.1.2.2.1.14.1 = Counter32: 12
.1.3.6.1.2.1.2.2.1.20.1 = Counter32: 3
.1.3.6.1.2.1.2.2.1.10.1 = Counter32: 100
.1.3.6.1.2.1.2.2.1.16.1 = Counter32: 200
";
    let clock = Clock::new();
    let mut mib = FakeMib::from_walk(walk_hc, &clock);
    let req = SnmpRequest {
        agent: "sw".into(),
        address: Ipv4Addr::new(10, 0, 0, 2),
        port: 161,
        auth: AuthSpec::V2c {
            community: Secret::new(b"c".to_vec()),
        },
        tables: vec![SnmpTable::IfCounters],
        max_repetitions: 10,
        known: None,
    };
    let o = snmp_poll::run(&mut mib, &mut clock.clone(), &req, false);
    assert_eq!(
        o.result.capability.unwrap().choices[0].alt.as_deref(),
        Some("ifXTableCounters")
    );
    assert!(o.rows.iter().any(|r| matches!(
        r,
        Row::IfCounter {
            index: 1,
            in_octets: Some(5_000_000_000),
            out_octets: Some(6_000_000_000),
            in_errors: Some(12),
            out_errors: Some(3),
        }
    )));

    // Without ifHCInOctets, falls back to 32-bit ifTableCounters.
    let mut mib32 = FakeMib::from_walk(walk_hc, &clock).without("1.3.6.1.2.1.31.1.1.1.6");
    let o32 = snmp_poll::run(&mut mib32, &mut clock.clone(), &req, false);
    assert_eq!(
        o32.result.capability.unwrap().choices[0].alt.as_deref(),
        Some("ifTableCounters")
    );
    assert!(o32.rows.iter().any(|r| matches!(
        r,
        Row::IfCounter {
            index: 1,
            in_octets: Some(100),
            out_octets: Some(200),
            in_errors: Some(12),
            out_errors: Some(3),
        }
    )));
}

/// REQ: DSC-004 (T45.1) — `EtherLike` duplex, HOST-RESOURCES CPU/RAM/storage, and ENTITY-SENSOR
/// Celsius scaling, skipping unknown duplex, unavailable sensors, and non-Celsius sensors.
#[test]
fn dsc_004_t45_1_etherlike_host_resources_and_entity_sensor() {
    let walk = "\
.1.3.6.1.2.1.10.7.2.1.19.1 = INTEGER: 3
.1.3.6.1.2.1.10.7.2.1.19.2 = INTEGER: 2
.1.3.6.1.2.1.10.7.2.1.19.3 = INTEGER: 1
.1.3.6.1.2.1.25.3.3.1.2.1 = INTEGER: 20
.1.3.6.1.2.1.25.3.3.1.2.2 = INTEGER: 40
.1.3.6.1.2.1.25.3.3.1.2.3 = INTEGER: 150
.1.3.6.1.2.1.25.2.3.1.2.1 = OID: .1.3.6.1.2.1.25.2.1.2
.1.3.6.1.2.1.25.2.3.1.4.1 = INTEGER: 1024
.1.3.6.1.2.1.25.2.3.1.5.1 = INTEGER: 1000
.1.3.6.1.2.1.25.2.3.1.6.1 = INTEGER: 250
.1.3.6.1.2.1.25.2.3.1.2.2 = OID: .1.3.6.1.2.1.25.2.1.2
.1.3.6.1.2.1.25.2.3.1.4.2 = INTEGER: 1024
.1.3.6.1.2.1.25.2.3.1.5.2 = INTEGER: 1000
.1.3.6.1.2.1.25.2.3.1.6.2 = INTEGER: 750
.1.3.6.1.2.1.25.2.3.1.2.3 = OID: .1.3.6.1.2.1.25.2.1.4
.1.3.6.1.2.1.25.2.3.1.4.3 = INTEGER: 4096
.1.3.6.1.2.1.25.2.3.1.5.3 = INTEGER: 100
.1.3.6.1.2.1.25.2.3.1.6.3 = INTEGER: 42
.1.3.6.1.2.1.25.2.3.1.2.4 = OID: .1.3.6.1.2.1.25.2.1.9
.1.3.6.1.2.1.25.2.3.1.4.4 = INTEGER: 4096
.1.3.6.1.2.1.25.2.3.1.5.4 = INTEGER: 200
.1.3.6.1.2.1.25.2.3.1.6.4 = INTEGER: 130
.1.3.6.1.2.1.99.1.1.1.1.1 = INTEGER: 8
.1.3.6.1.2.1.99.1.1.1.2.1 = INTEGER: 9
.1.3.6.1.2.1.99.1.1.1.3.1 = INTEGER: 1
.1.3.6.1.2.1.99.1.1.1.4.1 = INTEGER: 465
.1.3.6.1.2.1.99.1.1.1.5.1 = INTEGER: 1
.1.3.6.1.2.1.99.1.1.1.1.2 = INTEGER: 8
.1.3.6.1.2.1.99.1.1.1.2.2 = INTEGER: 9
.1.3.6.1.2.1.99.1.1.1.3.2 = INTEGER: 0
.1.3.6.1.2.1.99.1.1.1.4.2 = INTEGER: 99
.1.3.6.1.2.1.99.1.1.1.5.2 = INTEGER: 2
.1.3.6.1.2.1.99.1.1.1.1.3 = INTEGER: 10
.1.3.6.1.2.1.99.1.1.1.2.3 = INTEGER: 9
.1.3.6.1.2.1.99.1.1.1.3.3 = INTEGER: 0
.1.3.6.1.2.1.99.1.1.1.4.3 = INTEGER: 4500
.1.3.6.1.2.1.99.1.1.1.5.3 = INTEGER: 1
";
    let rows = rows_of(
        walk,
        &[
            SnmpTable::Etherlike,
            SnmpTable::HostResources,
            SnmpTable::EntitySensor,
        ],
    );
    let out = interpret(&rows, &cx("sw-h", &[], &InfraSet::default()));
    let dev = &out.health.devices[0];
    assert_eq!(dev.cpu_pct, Some(30.0));
    assert_eq!(dev.mem_pct, Some(50.0));
    assert_eq!(dev.storage_pct, Some(65.0));
    assert_eq!(dev.temp_c, Some(46.5));
    assert_eq!(out.health.ports.len(), 2, "unknown duplex skipped");
    assert_eq!(out.health.ports[0].port_id, "if1");
    assert_eq!(out.health.ports[0].full_duplex, Some(true));
    assert_eq!(out.health.ports[1].port_id, "if2");
    assert_eq!(out.health.ports[1].full_duplex, Some(false));
}

/// REQ: DSC-004 (T45.1) — two full SNMP poll -> interpret -> `HealthStore` rounds compute port bps
/// rates alongside duplex, errors, CPU, RAM, storage, and temperature.
#[test]
fn dsc_004_t45_1_snmp_two_round_health_store_rates() {
    use super::super::health_store::HealthStore;
    use crate::cmdb::model::SourceId;

    let make_walk = |rx: u64, tx: u64, rx_err: u32, tx_err: u32| {
        format!(
            "\
.1.3.6.1.2.1.2.2.1.2.1 = STRING: eth0
.1.3.6.1.2.1.2.2.1.6.1 = Hex-STRING: 94 60 D5 AA 00 01 
.1.3.6.1.2.1.2.2.1.8.1 = INTEGER: 1
.1.3.6.1.2.1.31.1.1.1.1.1 = STRING: eth0
.1.3.6.1.2.1.31.1.1.1.15.1 = Gauge32: 1000
.1.3.6.1.2.1.31.1.1.1.6.1 = Counter64: {rx}
.1.3.6.1.2.1.31.1.1.1.10.1 = Counter64: {tx}
.1.3.6.1.2.1.2.2.1.14.1 = Counter32: {rx_err}
.1.3.6.1.2.1.2.2.1.20.1 = Counter32: {tx_err}
.1.3.6.1.2.1.10.7.2.1.19.1 = INTEGER: 3
.1.3.6.1.2.1.25.3.3.1.2.1 = INTEGER: 22
.1.3.6.1.2.1.25.2.3.1.2.1 = OID: .1.3.6.1.2.1.25.2.1.2
.1.3.6.1.2.1.25.2.3.1.4.1 = INTEGER: 1024
.1.3.6.1.2.1.25.2.3.1.5.1 = INTEGER: 100
.1.3.6.1.2.1.25.2.3.1.6.1 = INTEGER: 40
.1.3.6.1.2.1.25.2.3.1.2.2 = OID: .1.3.6.1.2.1.25.2.1.4
.1.3.6.1.2.1.25.2.3.1.4.2 = INTEGER: 4096
.1.3.6.1.2.1.25.2.3.1.5.2 = INTEGER: 100
.1.3.6.1.2.1.25.2.3.1.6.2 = INTEGER: 55
.1.3.6.1.2.1.99.1.1.1.1.1 = INTEGER: 8
.1.3.6.1.2.1.99.1.1.1.2.1 = INTEGER: 9
.1.3.6.1.2.1.99.1.1.1.3.1 = INTEGER: 1
.1.3.6.1.2.1.99.1.1.1.4.1 = INTEGER: 412
.1.3.6.1.2.1.99.1.1.1.5.1 = INTEGER: 1
"
        )
    };
    let tables = [
        SnmpTable::Ifmib,
        SnmpTable::IfCounters,
        SnmpTable::Etherlike,
        SnmpTable::HostResources,
        SnmpTable::EntitySensor,
    ];
    let store = HealthStore::default();
    let src = SourceId::named("snmp", "sw-health");
    let infra = InfraSet::default();

    let r1 = interpret(
        &rows_of(&make_walk(1_000_000, 2_000_000, 1, 2), &tables),
        &cx("sw-health", &[], &infra),
    );
    store.record_source_poll(&src, &r1.health.devices, &r1.health.ports, 10_000);
    let r2 = interpret(
        &rows_of(&make_walk(1_125_000, 2_250_000, 2, 2), &tables),
        &cx("sw-health", &[], &infra),
    );
    store.record_source_poll(&src, &r2.health.devices, &r2.health.ports, 10_010);

    let snap = store.snapshot_discovery(true, None, 0, 10_010);
    assert_eq!(snap.devices[0].cpu_pct, Some(22.0));
    assert_eq!(snap.devices[0].mem_pct, Some(40.0));
    assert_eq!(snap.devices[0].storage_pct, Some(55.0));
    assert_eq!(snap.devices[0].temp_c, Some(41.2));
    let p = &snap.ports[0];
    assert_eq!(p.port_id, "if1");
    assert_eq!(p.speed_mbps, Some(1_000));
    assert_eq!(p.full_duplex, Some(true));
    assert_eq!(p.rx_bps, Some(100_000));
    assert_eq!(p.tx_bps, Some(200_000));
    assert_eq!(p.rx_errors, Some(2));
    assert_eq!(p.tx_errors, Some(2));
}
