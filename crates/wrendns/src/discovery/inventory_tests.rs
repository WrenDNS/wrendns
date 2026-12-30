//! Tests for the inventory's merge, caps, retention, mutes and storage (DSC-008, DSC-015,
//! ADR-910, ADR-923). Requirement IDs are in the test names (`dsc_008_...`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use arc_swap::ArcSwap;
use wrendns_net::Neighbor;

use crate::devices::{Lease, Leases};
use crate::discovery::inventory::*;
use crate::discovery::sources::{
    Ipv4Subnet, ifindex_names, lease_observations, neighbour_observations, parse_mac,
};
use crate::discovery::{store, thread};

const A: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
const B: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x66];
/// Locally administered (the randomised bit set).
const RND: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x77];

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn obs(source: Source, mac: Option<[u8; 6]>, addr: Option<&str>, seen: u64) -> Observation {
    let mut o = Observation::new(source, seen);
    o.mac = mac;
    o.ip = addr.map(ip);
    o
}

/// A distinct MAC per number, for filling the caps.
fn mac_n(i: u32) -> [u8; 6] {
    let [b0, b1, b2, b3] = i.to_be_bytes();
    [0x00, 0x11, b0, b1, b2, b3]
}

fn key_mac(m: [u8; 6]) -> Key {
    Key::Mac(m)
}

/// A count as a `u32`, saturating (the caps are far below it).
fn cap32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("tt-inv-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn dsc_008_mac_keyed_precedence() {
    let mut inv = Inventory::new(0);
    inv.apply(
        &[obs(Source::Router, Some(A), Some("192.168.1.10"), 100)],
        100,
    );
    inv.apply(
        &[obs(Source::Neighbor, Some(A), Some("192.168.1.11"), 200)],
        200,
    );
    let rows = [obs(Source::Import, Some(A), Some("192.168.1.12"), 210)];
    inv.apply_import("scan", &rows, 210).unwrap();
    assert_eq!(inv.len(), 1, "one entry per MAC");
    let e = inv.get(&key_mac(A)).unwrap();
    // The router's class 1 binding is current even though the neighbour table is newer.
    assert_eq!(e.current().unwrap().ip, ip("192.168.1.10"));
    assert_eq!(e.addrs.len(), 3, "the others are kept as aliases");
    // A newer router answer for another address becomes current.
    inv.apply(
        &[obs(Source::Router, Some(A), Some("192.168.1.11"), 300)],
        300,
    );
    let e = inv.get(&key_mac(A)).unwrap();
    assert_eq!(e.current().unwrap().ip, ip("192.168.1.11"));
}

#[test]
fn dsc_008_same_ip_two_macs_flags_conflict() {
    let mut inv = Inventory::new(0);
    inv.apply(
        &[obs(Source::Router, Some(A), Some("192.168.1.50"), 100)],
        100,
    );
    inv.apply(
        &[obs(Source::Neighbor, Some(B), Some("192.168.1.50"), 200)],
        200,
    );
    let b = inv.get(&key_mac(B)).unwrap();
    assert!(b.conflict, "the newer claim is flagged");
    assert_eq!(b.current().unwrap().ip, ip("192.168.1.50"));
    let a = inv.get(&key_mac(A)).unwrap();
    assert!(a.conflict, "the displaced entry is flagged too");
    assert!(a.addrs.iter().all(|x| x.ip != ip("192.168.1.50")));
    assert_eq!(
        inv.visible_findings(&key_mac(B), 200),
        vec![FindingKind::IpConflict]
    );
    // The displaced claim is gone, but the hold keeps the flag through the sweep (ADR-923).
    inv.sweep(300, u64::MAX / 2, u64::MAX / 2);
    assert!(inv.get(&key_mac(B)).unwrap().conflict, "held after a sweep");
    // Once the hold has passed with no competing claim, the sweep clears it.
    inv.sweep(200 + CONFLICT_HOLD_SECS + 1, u64::MAX / 2, u64::MAX / 2);
    assert!(!inv.get(&key_mac(B)).unwrap().conflict);
    assert!(!inv.get(&key_mac(A)).unwrap().conflict);
}

/// REQ: DSC-008 (review fix, MEDIUM) — an address conflict survives the polls in which the two
/// devices take turns: a sweep runs after every poll, and the flag still shows.
#[test]
fn dsc_008_conflict_survives_polls() {
    let mut inv = Inventory::new(0);
    let a_key = key_mac(A);
    let b_key = key_mac(B);
    for t in (100u64..=460).step_by(60) {
        // The router says A has .60; the neighbour table says B has .60. Each claim is newer.
        let (router_seen, neigh_seen) = (t, t + 30);
        inv.apply(
            &[obs(
                Source::Router,
                Some(A),
                Some("192.168.1.60"),
                router_seen,
            )],
            router_seen,
        );
        inv.sweep(router_seen, u64::MAX / 2, u64::MAX / 2);
        // B has not claimed the address yet in the first round.
        if t > 100 {
            assert!(
                inv.visible_findings(&a_key, router_seen)
                    .contains(&FindingKind::IpConflict),
                "A shows the conflict after the router poll at {t}"
            );
        }
        inv.apply(
            &[obs(
                Source::Neighbor,
                Some(B),
                Some("192.168.1.60"),
                neigh_seen,
            )],
            neigh_seen,
        );
        inv.sweep(neigh_seen, u64::MAX / 2, u64::MAX / 2);
        assert!(
            inv.visible_findings(&b_key, neigh_seen)
                .contains(&FindingKind::IpConflict),
            "B shows the conflict after the neighbour poll at {t}"
        );
    }
    // Both claims stop. The flag clears only once the hold has passed.
    let last = 460 + 30;
    inv.sweep(last + CONFLICT_HOLD_SECS - 1, u64::MAX / 2, u64::MAX / 2);
    assert!(inv.get(&b_key).unwrap().conflict, "still inside the hold");
    inv.sweep(last + CONFLICT_HOLD_SECS + 1, u64::MAX / 2, u64::MAX / 2);
    assert!(!inv.get(&a_key).unwrap().conflict);
    assert!(!inv.get(&b_key).unwrap().conflict);
}

#[test]
fn dsc_008_import_never_overrides_l2() {
    let mut inv = Inventory::new(0);
    inv.apply(
        &[obs(Source::Neighbor, Some(A), Some("192.168.1.20"), 100)],
        100,
    );
    let rows = [
        obs(Source::Import, Some(A), Some("192.168.1.99"), 110),
        obs(Source::Import, Some(B), Some("192.168.1.20"), 110),
    ];
    inv.apply_import("scan", &rows, 110).unwrap();
    let a = inv.get(&key_mac(A)).unwrap();
    assert_eq!(a.current().unwrap().ip, ip("192.168.1.20"));
    assert_eq!(a.current().unwrap().source, Source::Neighbor);
    // The import's claim on the same address does not take it from A.
    assert!(
        inv.snmp_eligible_address(ip("192.168.1.20")),
        "A keeps its class 2 binding"
    );
    // REQ: DSC-008 — an import is a claim, not a current owner: it raises no conflict (ADR-923).
    assert!(!inv.get(&key_mac(B)).unwrap().conflict);
    assert_eq!(inv.visible_findings(&key_mac(B), 110), Vec::new());
    inv.sweep(110, u64::MAX / 2, u64::MAX / 2);
    assert!(!inv.get(&key_mac(A)).unwrap().conflict);
}

#[test]
fn dsc_008_ip_only_merges_when_mac_arrives() {
    let mut inv = Inventory::new(0);
    inv.apply(&[obs(Source::Mdns, None, Some("192.168.1.30"), 100)], 100);
    assert!(inv.get(&Key::Ip(ip("192.168.1.30"))).is_some());
    inv.apply(
        &[obs(Source::Router, Some(A), Some("192.168.1.30"), 110)],
        110,
    );
    assert!(inv.get(&Key::Ip(ip("192.168.1.30"))).is_none());
    let e = inv.get(&key_mac(A)).unwrap();
    assert!(e.addrs.iter().any(|b| b.ip == ip("192.168.1.30")));
    assert_eq!(inv.len(), 1);
}

/// REQ: DSC-008 (review fix 2) — a known MAC absorbs an IP-only entry for its address, not only a
/// new MAC does.
#[test]
fn dsc_008_known_mac_absorbs_ip_only() {
    let mut inv = Inventory::new(0);
    inv.apply(
        &[obs(Source::Router, Some(A), Some("192.168.1.31"), 100)],
        100,
    );
    inv.apply(&[obs(Source::Mdns, None, Some("192.168.1.32"), 110)], 110);
    assert!(inv.get(&Key::Ip(ip("192.168.1.32"))).is_some());
    inv.apply(
        &[obs(Source::Neighbor, Some(A), Some("192.168.1.32"), 120)],
        120,
    );
    assert!(inv.get(&Key::Ip(ip("192.168.1.32"))).is_none());
    let e = inv.get(&key_mac(A)).unwrap();
    assert!(e.addrs.iter().any(|b| b.ip == ip("192.168.1.32")));
    assert!(e.addrs.iter().any(|b| b.ip == ip("192.168.1.31")));
    assert_eq!(inv.len(), 1);
}

/// REQ: DSC-008 (review fix 2) — an mDNS claim with no MAC for a router's address is the same
/// device: no conflict, and the router's binding stays current.
#[test]
fn dsc_008_mdns_ip_only_keeps_router_binding() {
    let mut inv = Inventory::new(0);
    inv.apply(
        &[obs(Source::Router, Some(A), Some("192.168.1.33"), 100)],
        100,
    );
    let mut m = obs(Source::Mdns, None, Some("192.168.1.33"), 200);
    m.name = Some((NameKind::Mdns, "printer".to_owned()));
    // Repeated every minute, as the thread does.
    for t in [200u64, 260, 320] {
        m.seen = t;
        inv.apply(std::slice::from_ref(&m), t);
    }
    assert_eq!(inv.len(), 1, "no second device for the address");
    let e = inv.get(&key_mac(A)).unwrap();
    assert_eq!(e.current().unwrap().ip, ip("192.168.1.33"));
    assert_eq!(e.current().unwrap().source, Source::Router);
    assert!(!e.conflict, "a claim without a MAC is not a conflict");
    assert!(
        e.names.iter().any(|n| n.kind == NameKind::Mdns),
        "its name lands on the device"
    );
}

/// REQ: DSC-008 (review fix 2) — a routed scan row (no MAC) for a known address joins that device.
#[test]
fn dsc_008_routed_import_joins_known_device() {
    let mut inv = Inventory::new(0);
    inv.apply(
        &[obs(Source::Router, Some(A), Some("192.168.1.34"), 100)],
        100,
    );
    let mut row = obs(Source::Import, None, Some("192.168.1.34"), 110);
    row.name = Some((NameKind::Import, "scan-host".to_owned()));
    inv.apply_import("scan.xml", &[row], 110).unwrap();
    assert_eq!(inv.len(), 1, "no duplicate IP-only entry");
    let e = inv.get(&key_mac(A)).unwrap();
    assert!(!e.conflict, "a routed row is not a second device");
    assert!(e.names.iter().any(|n| n.kind == NameKind::Import));
}

/// REQ: DSC-008 (review fix 2) — a claim from a source with no class never makes an address an
/// SNMP destination (ADR-907, ADR-923), even when it is the only source.
#[test]
fn dsc_008_mdns_and_ha_addresses_are_never_snmp_eligible() {
    let mut inv = Inventory::new(0);
    inv.apply(
        &[obs(Source::Mdns, Some(A), Some("192.168.1.35"), 100)],
        100,
    );
    inv.apply(
        &[obs(
            Source::HomeAssistant,
            Some(B),
            Some("192.168.1.36"),
            100,
        )],
        100,
    );
    assert!(!inv.snmp_eligible_address(ip("192.168.1.35")));
    assert!(!inv.snmp_eligible_address(ip("192.168.1.36")));
    assert!(!inv.get(&key_mac(A)).unwrap().snmp_eligible());
    assert!(!Source::Mdns.is_current());
    assert!(!Source::HomeAssistant.is_current());
    assert!(!Source::Snmp.is_current());
    assert!(!Source::Config.is_current());
    assert_eq!(Source::Router.class(), Some(1));
    assert_eq!(Source::Neighbor.class(), Some(2));
    assert_eq!(Source::SnmpArp.class(), Some(3));
    assert_eq!(Source::Import.class(), Some(4));
    assert_eq!(Source::History.class(), Some(5));
}

/// REQ: DSC-008 (review fix 4) — an import's claim on a neighbour's address keeps its own record,
/// so the neighbour's record still expires and the address stops being SNMP-eligible.
#[test]
fn dsc_008_import_does_not_refresh_neighbour_record() {
    let mut inv = Inventory::new(0);
    inv.apply(
        &[obs(Source::Neighbor, Some(A), Some("192.168.1.37"), 100)],
        100,
    );
    let rows = [obs(Source::Import, Some(A), Some("192.168.1.37"), 1_000)];
    inv.apply_import("scan", &rows, 1_000).unwrap();
    inv.expire_source(Source::Neighbor, 1_000, 120);
    assert!(
        !inv.snmp_eligible_address(ip("192.168.1.37")),
        "the stale neighbour binding expired"
    );
    assert!(inv.get(&key_mac(A)).is_some(), "the import keeps the entry");
}

/// REQ: DSC-008 (review fix 5) — a renamed device shows its new name, not its old one.
#[test]
fn dsc_008_rename_replaces_name() {
    let mut inv = Inventory::new(0);
    let mut a = obs(Source::Router, Some(A), Some("192.168.1.38"), 100);
    a.name = Some((NameKind::RouterAlias, "old".to_owned()));
    a.name_origin = Some("gateway".to_owned());
    inv.apply(std::slice::from_ref(&a), 100);
    a.name = Some((NameKind::RouterAlias, "new".to_owned()));
    a.seen = 200;
    inv.apply(std::slice::from_ref(&a), 200);
    let e = inv.get(&key_mac(A)).unwrap();
    assert_eq!(e.display_name().unwrap().label, "new");
    assert_eq!(e.names.len(), 1, "the old name is replaced, not kept");
    // A second router keeps its own alias beside the first.
    let mut b = obs(Source::Router, Some(A), Some("192.168.1.38"), 210);
    b.name = Some((NameKind::RouterAlias, "other".to_owned()));
    b.name_origin = Some("opnsense".to_owned());
    inv.apply(std::slice::from_ref(&b), 210);
    assert_eq!(inv.get(&key_mac(A)).unwrap().names.len(), 2);
}

#[test]
fn dsc_008_randomized_mac_flagged() {
    let mut inv = Inventory::new(0);
    let now = LEARNING_SECS + 1;
    let report = inv.apply(
        &[obs(Source::Router, Some(RND), Some("192.168.1.40"), now)],
        now,
    );
    assert!(inv.get(&key_mac(RND)).unwrap().randomized);
    assert_eq!(
        report.new_devices,
        Vec::<Key>::new(),
        "no stable-identity finding"
    );
    let report = inv.apply(
        &[obs(Source::Router, Some(A), Some("192.168.1.41"), now)],
        now,
    );
    assert_eq!(report.new_devices, vec![key_mac(A)]);
}

#[test]
fn dsc_008_empty_start_learning_period() {
    let mut inv = Inventory::new(1000);
    assert_eq!(inv.learning_until(), 1000 + LEARNING_SECS);
    assert!(inv.learning(1000));
    let during = inv.apply(
        &[obs(Source::Router, Some(A), Some("192.168.1.5"), 1000)],
        1000,
    );
    assert_eq!(
        during.new_devices,
        Vec::<Key>::new(),
        "no alerts while learning"
    );
    let after = inv.apply(
        &[obs(
            Source::Router,
            Some(B),
            Some("192.168.1.6"),
            1000 + LEARNING_SECS,
        )],
        1000 + LEARNING_SECS,
    );
    assert_eq!(after.new_devices, vec![key_mac(B)]);
    // A device learnt during the period never alerts later.
    let again = inv.apply(
        &[obs(
            Source::Router,
            Some(A),
            Some("192.168.1.5"),
            2 * LEARNING_SECS,
        )],
        2 * LEARNING_SECS,
    );
    assert_eq!(again.new_devices, Vec::<Key>::new());
}

#[test]
fn dsc_008_only_class_1_3_snmp_eligible() {
    let mut inv = Inventory::new(0);
    inv.apply(
        &[obs(Source::Neighbor, Some(A), Some("192.168.1.70"), 100)],
        100,
    );
    inv.apply(
        &[obs(Source::History, Some(B), Some("192.168.1.71"), 100)],
        100,
    );
    let rows = [obs(Source::Import, Some(RND), Some("192.168.1.72"), 100)];
    inv.apply_import("scan", &rows, 100).unwrap();
    assert!(
        inv.snmp_eligible_address(ip("192.168.1.70")),
        "class 2 is eligible"
    );
    assert!(
        !inv.snmp_eligible_address(ip("192.168.1.71")),
        "history never is"
    );
    assert!(
        !inv.snmp_eligible_address(ip("192.168.1.72")),
        "imports never are"
    );
    assert!(inv.get(&key_mac(A)).unwrap().snmp_eligible());
    assert!(!inv.get(&key_mac(B)).unwrap().snmp_eligible());
}

#[test]
fn dsc_008_caps_and_retention() {
    // 4,096 MAC entries: the least recently seen goes first.
    let mut inv = Inventory::new(0);
    for i in 1..=4_100u32 {
        let seen = u64::from(i);
        inv.apply(&[obs(Source::Neighbor, Some(mac_n(i)), None, seen)], seen);
    }
    assert_eq!(inv.len(), MAX_MAC_ENTRIES);
    assert!(inv.get(&key_mac(mac_n(1))).is_none());
    assert!(inv.get(&key_mac(mac_n(4_100))).is_some());

    // 1,024 IP-only entries.
    let mut ips = Inventory::new(0);
    for i in 0..1_100u32 {
        let seen = u64::from(i) + 1;
        let addr = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
        let mut o = Observation::new(Source::Mdns, seen);
        o.ip = Some(addr);
        ips.apply(&[o], seen);
    }
    let ip_only = ips.entries().filter(|e| e.mac().is_none()).count();
    assert_eq!(ip_only, MAX_IP_ONLY_ENTRIES);

    // 16 imports of 4,096 rows: at most 8,192 import rows survive, the oldest going first.
    let mut imp = Inventory::new(0);
    let rows: Vec<Observation> = (0..4_096u32)
        .map(|i| obs(Source::Import, Some(mac_n(i)), None, 10))
        .collect();
    for n in 0..16u64 {
        imp.apply_import("scan", &rows, 10 + n).unwrap();
    }
    assert!(imp.import_rows() <= MAX_IMPORT_ROWS);
    assert_eq!(imp.imports().len(), 2);
    assert!(imp.imports().iter().all(|r| r.at >= 24));
    let too_many: Vec<Observation> = (0..4_097u32)
        .map(|i| obs(Source::Import, Some(mac_n(i)), None, 1))
        .collect();
    assert_eq!(
        imp.apply_import("big", &too_many, 1),
        Err(ImportError::TooManyRows {
            rows: 4_097,
            max: MAX_ROWS_PER_IMPORT
        })
    );

    // Retention: an entry seen only by the neighbour table ages out; one with a router binding does not.
    let mut ret = Inventory::new(0);
    ret.apply(
        &[obs(Source::Neighbor, Some(A), Some("192.168.1.80"), 100)],
        100,
    );
    ret.apply(
        &[obs(Source::Router, Some(B), Some("192.168.1.81"), 100)],
        100,
    );
    let later = 100 + 7 * 86_400 + 1;
    ret.expire_source(Source::Neighbor, later, 120);
    ret.sweep(later, 7 * 86_400, 30 * 86_400);
    assert!(ret.get(&key_mac(A)).is_none());
    assert!(ret.get(&key_mac(B)).is_some());
}

#[test]
fn dsc_008_expire_source_tolerates_one_missed_poll() {
    let mut inv = Inventory::new(0);
    inv.apply(
        &[obs(Source::Neighbor, Some(A), Some("192.168.1.90"), 100)],
        100,
    );
    // Two poll intervals is 120 s: one missed poll keeps the host.
    inv.expire_source(Source::Neighbor, 200, 120);
    assert!(inv.get(&key_mac(A)).unwrap().current().is_some());
    inv.expire_source(Source::Neighbor, 221, 120);
    assert!(inv.get(&key_mac(A)).unwrap().current().is_none());
}

#[test]
fn dsc_008_remove_import_drops_its_rows() {
    let mut inv = Inventory::new(0);
    let rows = [obs(Source::Import, Some(A), Some("192.168.1.60"), 10)];
    let (bit, _) = inv.apply_import("scan", &rows, 10).unwrap();
    assert!(inv.get(&key_mac(A)).is_some());
    assert!(inv.remove_import(bit));
    assert!(inv.get(&key_mac(A)).is_none(), "an entry left empty goes");
    assert_eq!(inv.imports().len(), 0usize);
    assert!(!inv.remove_import(bit));
}

#[test]
fn dsc_008_mute_per_entry_and_kind() {
    let mut inv = Inventory::new(0);
    inv.apply(
        &[obs(Source::Router, Some(A), Some("192.168.1.95"), 100)],
        100,
    );
    inv.apply(
        &[obs(Source::Router, Some(B), Some("192.168.1.95"), 200)],
        200,
    );
    let key = key_mac(B);
    inv.mute(key, FindingKind::IpConflict, Some(500));
    assert_eq!(inv.visible_findings(&key, 100), Vec::<FindingKind>::new());
    assert_eq!(
        inv.visible_findings(&key, 600),
        vec![FindingKind::IpConflict]
    );
    assert!(inv.unmute(&key, FindingKind::IpConflict));
    assert_eq!(
        inv.visible_findings(&key, 100),
        vec![FindingKind::IpConflict]
    );
    // Muting one entry leaves the other alone.
    inv.mute(key, FindingKind::IpConflict, None);
    assert_eq!(
        inv.visible_findings(&key_mac(A), 100),
        vec![FindingKind::IpConflict],
        "the other entry keeps its finding"
    );
}

/// REQ: DSC-008 (review fix 12) — mutes are capped (oldest first), and pruned for entries that
/// are gone or have expired.
#[test]
fn dsc_008_mutes_capped_and_pruned() {
    let mut inv = Inventory::new(0);
    for i in 0..(cap32(MAX_MUTES) + 50) {
        inv.mute(key_mac(mac_n(i)), FindingKind::NewDevice, None);
    }
    assert_eq!(inv.mutes().len(), MAX_MUTES);
    assert_eq!(inv.mutes().first().map(|m| m.key), Some(key_mac(mac_n(50))));
    // No entries exist, so every mute is pruned by the sweep.
    inv.sweep(0, u64::MAX / 2, u64::MAX / 2);
    assert_eq!(inv.mutes().len(), 0);

    let mut kept = Inventory::new(0);
    kept.apply(&[obs(Source::Router, Some(A), Some("192.168.1.96"), 1)], 1);
    kept.mute(key_mac(A), FindingKind::IpConflict, Some(5));
    kept.mute(key_mac(A), FindingKind::NewDevice, None);
    kept.sweep(10, u64::MAX / 2, u64::MAX / 2);
    assert_eq!(kept.mutes().len(), 1, "the expired mute is pruned");
    let big: Vec<Mute> = (0..(cap32(MAX_MUTES) + 9))
        .map(|i| Mute {
            key: key_mac(mac_n(i)),
            kind: FindingKind::NewDevice,
            until: None,
        })
        .collect();
    assert_eq!(
        Inventory::restore(Vec::new(), Vec::new(), big, 0)
            .mutes()
            .len(),
        MAX_MUTES
    );
}

/// REQ: DSC-008 (review fix 12) — a stored file is untrusted: what its imports no longer cover is
/// cleared, and a bit past the mask is refused.
#[test]
fn dsc_008_restore_checks_import_bits() {
    let mut e = Entry::new(key_mac(A), 1);
    e.import_bits = (1 << 2) | (1 << 3);
    e.addrs.push(Binding {
        ip: ip("192.168.1.100"),
        source: Source::Import,
        seen: 1,
        import_bit: Some(2),
    });
    e.addrs.push(Binding {
        ip: ip("192.168.1.101"),
        source: Source::Import,
        seen: 1,
        import_bit: Some(3),
    });
    let imports = vec![
        ImportRecord {
            bit: 2,
            at: 1,
            rows: 1,
            label: "kept".to_owned(),
        },
        ImportRecord {
            bit: 40,
            at: 1,
            rows: 1,
            label: "refused".to_owned(),
        },
    ];
    let inv = Inventory::restore(vec![e], imports, Vec::new(), 0);
    assert_eq!(inv.imports().len(), 1, "a bit past 15 is refused");
    let got = inv.get(&key_mac(A)).unwrap();
    assert_eq!(
        got.import_bits,
        1 << 2,
        "bit 3 is not held by a kept import"
    );
    assert_eq!(got.addrs.len(), 1);
    assert_eq!(got.addrs.first().map(|b| b.ip), Some(ip("192.168.1.100")));
}

#[test]
fn dsc_015_device_strings_sanitized() {
    assert_eq!(
        sanitize("Kitchen\u{0007}\nTablet", NAME_MAX),
        "KitchenTablet"
    );
    let long: String = "é".repeat(100);
    let cut = sanitize(&long, NAME_MAX);
    assert!(cut.len() <= NAME_MAX);
    assert!(cut.chars().all(|c| c == 'é'));
    let mut inv = Inventory::new(0);
    let mut o = obs(Source::Router, Some(A), Some("192.168.1.99"), 1);
    o.name = Some((NameKind::RouterAlias, "tab\u{1b}[31mlet".to_owned()));
    inv.apply(&[o], 1);
    let shown = inv
        .get(&key_mac(A))
        .unwrap()
        .display_name()
        .unwrap()
        .label
        .clone();
    assert!(!shown.chars().any(char::is_control));
}

#[test]
fn dsc_008_neighbor_skips_container_interfaces() {
    let root = std::env::temp_dir().join(format!("tt-inv-ifindex-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for (name, idx) in [
        ("eth0", "2"),
        ("docker0", "3"),
        ("veth1a2b", "4"),
        ("lo", "1"),
    ] {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ifindex"), format!("{idx}\n")).unwrap();
    }
    let names = ifindex_names(&root);
    assert_eq!(names.get(&2).map(String::as_str), Some("eth0"));
    let subnets = [Ipv4Subnet::parse("192.168.1.0/24").unwrap()];
    let neigh = |ip: &str, ifindex, state| Neighbor {
        ip: ip.parse().unwrap(),
        mac: A,
        ifindex,
        state,
    };
    let table = [
        neigh("192.168.1.10", 2, 0x02), // kept: eth0, REACHABLE
        neigh("192.168.1.11", 3, 0x02), // docker0: skipped
        neigh("192.168.1.12", 4, 0x02), // veth: skipped
        neigh("192.168.1.13", 2, 0x80), // PERMANENT: not in the accepted states
        neigh("192.168.1.14", 2, 0x20), // FAILED
        neigh("10.0.0.5", 2, 0x02),     // outside the configured subnet
        neigh("fe80::1", 2, 0x02),      // IPv6 not in scope yet
    ];
    let out = neighbour_observations(&table, &names, &subnets, 5);
    assert_eq!(out.len(), 1);
    assert_eq!(out.first().and_then(|o| o.ip), Some(ip("192.168.1.10")));
    let _ = std::fs::remove_dir_all(&root);
}

/// REQ: DSC-008 (review fix 6) — a row whose interface name is unknown is refused (fails closed).
#[test]
fn dsc_008_neighbor_unknown_interface_fails_closed() {
    let subnets = [Ipv4Subnet::parse("192.168.1.0/24").unwrap()];
    let table = [Neighbor {
        ip: ip("192.168.1.10"),
        mac: A,
        ifindex: 2,
        state: 0x02,
    }];
    let none: HashMap<u32, String> = HashMap::new();
    assert_eq!(
        neighbour_observations(&table, &none, &subnets, 5),
        Vec::new()
    );
}

/// REQ: DSC-008 (review fix 11) — a lease past its expiry is not a current answer.
#[test]
fn dsc_008_expired_lease_is_skipped() {
    let mut view: Leases = HashMap::new();
    let mut add = |n: u8, expires: u64| {
        let addr = Ipv4Addr::new(192, 168, 1, n);
        view.insert(
            addr,
            Lease {
                mac: "AA:BB:CC:DD:EE:FF".to_owned(),
                ip: addr,
                hostname: None,
                expires,
                router: None,
                offline: false,
                ipv6: Vec::new(),
            },
        );
    };
    add(201, 50); // expired at 100
    add(202, 0); // unknown expiry: kept
    add(203, 200); // still valid
    let out = lease_observations(&view, Source::Router, 100);
    assert_eq!(out.len(), 2);
    assert!(out.iter().all(|o| o.ip != Some(ip("192.168.1.201"))));
}

/// REQ: T8.2 (ADR-166) — an offline client (its router remembers it, doesn't see it now) gives
/// no current address binding: it isn't an observation, so its last address isn't refreshed.
#[test]
fn t8_2_offline_lease_is_not_an_observation() {
    let mut view: Leases = HashMap::new();
    let mut add = |n: u8, offline: bool| {
        let addr = Ipv4Addr::new(192, 168, 1, n);
        view.insert(
            addr,
            Lease {
                mac: "AA:BB:CC:DD:EE:FF".to_owned(),
                ip: addr,
                hostname: Some("old-ipad".to_owned()),
                expires: 0,
                router: None,
                offline,
                ipv6: Vec::new(),
            },
        );
    };
    add(53, true); // remembered, not connected
    add(54, false); // connected
    let out = lease_observations(&view, Source::Router, 100);
    assert_eq!(out.len(), 1);
    assert_eq!(out.first().and_then(|o| o.ip), Some(ip("192.168.1.54")));
}

/// REQ: DSC-008 — the containment tests cover every discovery module, not only the model.
#[test]
fn dsc_008_never_in_neighbors_or_leases() {
    // No discovery module names the policy neighbour table, the lease maps DNS names come from,
    // the mDNS name map, or the identify chain (ADR-910). `devices::Leases` is read, never written.
    let modules = [
        ("inventory.rs", include_str!("inventory.rs")),
        ("sources.rs", include_str!("sources.rs")),
        ("store.rs", include_str!("store.rs")),
        ("thread.rs", include_str!("thread.rs")),
        ("mod.rs", include_str!("mod.rs")),
    ];
    for (file, src) in modules {
        for banned in [
            "wrendns_policy",
            "Neighbors",
            "router_leases",
            "mdns_names",
            "peer_names",
            "identify::",
            "devices::Names",
        ] {
            assert!(!src.contains(banned), "{file} mentions {banned}");
        }
    }
}

/// REQ: DSC-008 (review fix 9) — a real backup of a data directory holding `inventory.json` does
/// not archive it. `anomaly.json` is archived in the same backup, as the control.
#[test]
fn dsc_008_inventory_file_not_in_backup() {
    let dir = temp_dir("backup");
    std::fs::write(dir.join(store::FILE_NAME), b"{}").unwrap();
    std::fs::write(dir.join("anomaly.json"), b"[]").unwrap();
    let mut cfg = wrendns_config::Config::default();
    cfg.node.data_dir = wrendns_config::SafeString::new(dir.to_string_lossy()).unwrap();
    let out = dir.join("out.ttbk");
    crate::backup::create(&[], &cfg, false, &out).unwrap();
    let manifest = crate::backup::show(&out).unwrap();
    assert!(
        manifest
            .entries
            .iter()
            .any(|e| e.path == "data/anomaly.json"),
        "control: a data file is archived"
    );
    assert!(
        manifest
            .entries
            .iter()
            .all(|e| !e.path.contains("inventory")),
        "inventory.json is never archived"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dsc_008_inventory_file_roundtrip_and_mode() {
    let mut inv = Inventory::new(500);
    inv.apply(
        &[obs(Source::Router, Some(A), Some("192.168.1.100"), 600)],
        600,
    );
    let rows = [obs(Source::Import, Some(B), Some("192.168.1.101"), 610)];
    inv.apply_import("scan.xml", &rows, 610).unwrap();
    inv.mute(key_mac(A), FindingKind::NewDevice, None);
    let mut want = inv.clone();
    want.clear_dirty();
    let bytes = store::to_json(&inv).unwrap();
    let back = store::from_json(&bytes).unwrap();
    assert_eq!(back, want, "the dirty flag is not stored");
    assert!(store::from_json(b"{\"version\":99}").is_none());

    let dir = temp_dir("store");
    store::save(&dir, &inv).unwrap();
    let loaded = store::load(&dir, 0);
    assert_eq!(loaded, want);
    assert!(!dir.join("inventory.json.tmp").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(store::path(&dir))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // A missing file is an empty start with a new learning period.
    let empty = store::load(&dir.join("nope"), 42);
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.learning_until(), 42 + LEARNING_SECS);
    let _ = std::fs::remove_dir_all(&dir);
}

/// REQ: DSC-008 (review fix 13) — a file this version cannot read is moved aside, not overwritten.
#[test]
fn dsc_008_unreadable_file_is_quarantined() {
    let dir = temp_dir("quarantine");
    std::fs::write(store::path(&dir), b"{\"version\":99}").unwrap();
    let inv = store::load(&dir, 7);
    assert!(inv.is_empty());
    assert_eq!(inv.learning_until(), 7 + LEARNING_SECS);
    assert!(!store::path(&dir).exists());
    let kept = std::fs::read(dir.join(store::QUARANTINE_NAME)).unwrap();
    assert_eq!(kept, b"{\"version\":99}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// REQ: DSC-008 (review fix, LOW) — a MAC-less claim joins the device that holds the address from
/// the same source, so no IP-only duplicate appears after the router binding has expired.
#[test]
fn dsc_008_mac_less_claim_joins_same_source_record() {
    let mut inv = Inventory::new(0);
    inv.apply(
        &[obs(Source::Router, Some(A), Some("192.168.1.33"), 100)],
        100,
    );
    inv.apply(
        &[obs(Source::Mdns, Some(A), Some("192.168.1.33"), 100)],
        100,
    );
    inv.expire_source(Source::Router, 1_000, 900);
    inv.apply(
        &[obs(Source::Mdns, None, Some("192.168.1.33"), 1_000)],
        1_000,
    );
    assert_eq!(inv.len(), 1, "no IP-only duplicate");
    assert!(inv.get(&Key::Ip(ip("192.168.1.33"))).is_none());
}

/// REQ: DSC-008 (review fix, LOW) — the four-binding cap counts addresses, not records: an
/// address keeps its router and neighbour records, and five addresses keep four.
#[test]
fn dsc_008_cap_counts_addresses_not_records() {
    let mut inv = Inventory::new(0);
    for k in 0..3u8 {
        let a = format!("192.168.1.{}", 70 + k);
        let t = 100 + u64::from(k);
        inv.apply(&[obs(Source::Router, Some(A), Some(a.as_str()), t)], t);
        inv.apply(&[obs(Source::Neighbor, Some(A), Some(a.as_str()), t)], t);
    }
    let e = inv.get(&key_mac(A)).unwrap();
    assert_eq!(e.addrs.len(), 6, "each address keeps its two records");
    let mut ips: Vec<IpAddr> = e.addrs.iter().map(|b| b.ip).collect();
    ips.sort();
    ips.dedup();
    assert_eq!(ips.len(), 3);

    let mut more = Inventory::new(0);
    for k in 0..5u8 {
        let a = format!("192.168.1.{}", 80 + k);
        let t = 100 + u64::from(k);
        more.apply(&[obs(Source::Router, Some(A), Some(a.as_str()), t)], t);
    }
    let e = more.get(&key_mac(A)).unwrap();
    assert_eq!(e.addrs.len(), MAX_ADDRS, "five addresses keep four");
    assert_eq!(
        e.current().unwrap().ip,
        ip("192.168.1.84"),
        "the newest is current"
    );
}

/// REQ: DSC-008 (review fix, LOW) — an earlier quarantined file is kept; the next takes a new name.
#[test]
fn dsc_008_quarantine_never_overwrites_an_earlier_file() {
    let dir = temp_dir("quarantine-twice");
    std::fs::write(dir.join(store::QUARANTINE_NAME), b"first").unwrap();
    std::fs::write(store::path(&dir), b"{\"version\":99}").unwrap();
    let inv = store::load(&dir, 7);
    assert!(inv.is_empty());
    assert!(!inv.writes_blocked());
    assert_eq!(
        std::fs::read(dir.join(store::QUARANTINE_NAME)).unwrap(),
        b"first"
    );
    let second = dir.join(format!("{}.1", store::QUARANTINE_NAME));
    assert_eq!(std::fs::read(second).unwrap(), b"{\"version\":99}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// REQ: DSC-008 (review fix, LOW) — a read error other than not-found moves the file aside, so
/// the next save cannot overwrite it.
#[test]
fn dsc_008_read_error_moves_the_file_aside() {
    let dir = temp_dir("read-error");
    // A directory where the file should be: reading it fails, and it can be moved.
    std::fs::create_dir_all(store::path(&dir)).unwrap();
    let inv = store::load(&dir, 7);
    assert!(inv.is_empty());
    assert!(!inv.writes_blocked());
    assert!(dir.join(store::QUARANTINE_NAME).is_dir());
    let _ = std::fs::remove_dir_all(&dir);
}

/// REQ: DSC-008 (review fix, LOW) — a store that could not move the owner's file aside refuses
/// to save over it.
#[test]
fn dsc_008_blocked_inventory_is_not_saved() {
    let dir = temp_dir("blocked");
    let mut inv = Inventory::new(0);
    inv.block_writes();
    assert!(store::save(&dir, &inv).is_err());
    assert!(!store::path(&dir).exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// REQ: DSC-008 (review fix 7) — an estimate of one copy of the inventory at the caps. The
/// estimate counts the entry structs and their heap buffers.
#[test]
fn dsc_008_entry_size_at_caps() {
    fn approx(e: &Entry) -> usize {
        let mut n = std::mem::size_of::<Entry>();
        n = n.saturating_add(
            e.addrs
                .capacity()
                .saturating_mul(std::mem::size_of::<Binding>()),
        );
        for nm in &e.names {
            n = n.saturating_add(std::mem::size_of::<NameEntry>());
            n = n.saturating_add(nm.label.capacity());
            n = n.saturating_add(nm.origin.as_ref().map_or(0, String::capacity));
        }
        n = n.saturating_add(e.ports.capacity().saturating_mul(2));
        n = n.saturating_add(e.port.as_ref().map_or(0, String::capacity));
        n
    }
    let mut entries: Vec<Entry> = Vec::new();
    for i in 1..=(cap32(MAX_MAC_ENTRIES) + cap32(MAX_IP_ONLY_ENTRIES)) {
        let mut e = if i <= cap32(MAX_MAC_ENTRIES) {
            Entry::new(key_mac(mac_n(i)), 1)
        } else {
            Entry::new(Key::Ip(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i))), 1)
        };
        for k in 0..cap32(MAX_ADDRS) {
            let a = IpAddr::V4(Ipv4Addr::from(0xc0a8_0000 + i * 4 + k));
            e.addrs.push(Binding {
                ip: a,
                source: Source::Router,
                seen: 1,
                import_bit: None,
            });
        }
        for k in 0..MAX_NAMES {
            e.names.push(NameEntry {
                kind: NameKind::RouterAlias,
                label: format!("device-{i}-{k}"),
                origin: Some("gateway".to_owned()),
                changed: 1,
                seen: 1,
                confirmed: 0,
            });
        }
        e.ports = (0..u16::try_from(MAX_PORTS).unwrap_or(0)).collect();
        entries.push(e);
    }
    let per_entry: usize = entries.iter().map(approx).sum::<usize>() / entries.len();
    assert!(
        per_entry <= 1_024,
        "a full entry estimates at {per_entry} B; the caps assume about 600 B"
    );
    let inv = Inventory::restore(entries, Vec::new(), Vec::new(), 0);
    assert_eq!(inv.len(), MAX_MAC_ENTRIES + MAX_IP_ONLY_ENTRIES);
    let json = store::to_json(&inv).unwrap();
    assert!(
        json.len() < 8 * 1024 * 1024,
        "the saved file is {} B",
        json.len()
    );
}

#[test]
fn dsc_008_write_cadence() {
    assert!(store::write_due(true, 1_000, 0, false));
    assert!(
        !store::write_due(true, 1_000, 500, false),
        "15 min ordinarily"
    );
    assert!(
        store::write_due(true, 1_000, 500, true),
        "a minute after an import"
    );
    assert!(!store::write_due(false, 5_000, 0, true), "nothing to save");
}

#[test]
fn dsc_008_tick_reads_router_view() {
    let mut view: Leases = HashMap::new();
    view.insert(
        Ipv4Addr::new(192, 168, 1, 120),
        Lease {
            mac: "AA:BB:CC:DD:EE:FF".to_owned(),
            ip: Ipv4Addr::new(192, 168, 1, 120),
            hostname: Some("printer".to_owned()),
            expires: 0,
            router: Some("gateway".to_owned()),
            offline: false,
            ipv6: Vec::new(),
        },
    );
    let providers = thread::Providers {
        routers: Some(Arc::new(ArcSwap::from_pointee(view))),
        ..Default::default()
    };
    let mut inv = Inventory::new(0);
    thread::tick(&mut inv, &providers, 100);
    let m = parse_mac("aa:bb:cc:dd:ee:ff").unwrap();
    let e = inv.get(&key_mac(m)).unwrap();
    assert_eq!(e.current().unwrap().source, Source::Router);
    assert_eq!(e.display_name().unwrap().kind, NameKind::RouterAlias);
    assert!(inv.is_dirty());
}

/// A router view with one client (`hostname` is the router's name for it) and the local names.
fn dsc_925_providers(hostname: &str, local: &[(&str, &str, &str)]) -> thread::Providers {
    let mut view: Leases = HashMap::new();
    view.insert(
        Ipv4Addr::new(192, 0, 2, 38),
        Lease {
            mac: "00:11:22:33:44:55".to_owned(),
            ip: Ipv4Addr::new(192, 0, 2, 38),
            hostname: Some(hostname.to_owned()),
            expires: 0,
            router: Some("gateway".to_owned()),
            offline: false,
            ipv6: Vec::new(),
        },
    );
    let names = crate::discovery::local_names::LocalNames::from_parts(local.iter().copied(), []);
    thread::Providers {
        routers: Some(Arc::new(ArcSwap::from_pointee(view))),
        local_names: Some(Arc::new(ArcSwap::from_pointee(names))),
        ..Default::default()
    }
}

/// REQ: DSC-925 (T44.0, GitHub issue 225) - a device the router still calls by its old name, with
/// a configured local record for its address, shows the record's name; the router's name stays
/// listed as the router's.
#[test]
fn dsc_925_local_record_wins_over_router_alias() {
    let providers = dsc_925_providers("old-name", &[("new-name.home.arpa", "A", "192.0.2.38")]);
    let mut inv = Inventory::new(0);
    thread::tick(&mut inv, &providers, 100);
    let e = inv.get(&key_mac(A)).unwrap();
    let shown = e.display_name().unwrap();
    assert_eq!(shown.kind, NameKind::LocalRecord);
    assert_eq!(shown.label, "new-name.home.arpa");
    assert!(
        e.names
            .iter()
            .any(|n| n.kind == NameKind::RouterAlias && n.label == "old-name"),
        "the router's name is kept beside it"
    );
    assert!(NameKind::LocalRecord.rank() < NameKind::DnsPtr.rank());
    assert!(NameKind::DnsPtr.rank() < NameKind::RouterAlias.rank());
    assert_ne!(
        e.sources & Source::Dns.bit(),
        0,
        "the node's DNS counts as a source"
    );
    // The record goes: so does the name.
    let empty = thread::Providers {
        routers: providers.routers.clone(),
        local_names: Some(Arc::new(ArcSwap::from_pointee(
            crate::discovery::local_names::LocalNames::default(),
        ))),
        ..Default::default()
    };
    thread::tick(&mut inv, &empty, 160);
    let e = inv.get(&key_mac(A)).unwrap();
    assert_eq!(e.display_name().unwrap().kind, NameKind::RouterAlias);
}

/// REQ: DSC-925 - two sources with different names: both are given, with their sources and times.
#[test]
fn dsc_925_conflict_shown() {
    let providers = dsc_925_providers(
        "old-name",
        &[("10.2.0.192.in-addr.arpa", "PTR", "new-name.home.arpa")],
    );
    let mut inv = Inventory::new(0);
    thread::tick(&mut inv, &providers, 100);
    let e = inv.get(&key_mac(A)).unwrap();
    assert!(e.name_conflict().is_none(), "the PTR is another address's");
    let providers = dsc_925_providers(
        "old-name",
        &[("38.2.0.192.in-addr.arpa", "PTR", "new-name.home.arpa")],
    );
    thread::tick(&mut inv, &providers, 200);
    let e = inv.get(&key_mac(A)).unwrap();
    let (shown, other) = e.name_conflict().expect("a conflict");
    assert_eq!(
        (shown.kind.source(), shown.label.as_str()),
        (Source::Dns, "new-name.home.arpa")
    );
    assert_eq!(
        (other.kind.source(), other.label.as_str()),
        (Source::Router, "old-name")
    );
    assert_eq!((shown.changed, shown.seen), (200, 200));
    assert_eq!((other.changed, other.seen), (100, 200));
    // UniFi's history is not a current name: no conflict from it.
    let mut inv = Inventory::new(0);
    let mut o = obs(Source::Router, Some(A), Some("192.0.2.38"), 10);
    o.name = Some((NameKind::RouterAlias, "tv".to_owned()));
    let mut h = obs(Source::History, Some(A), Some("192.0.2.38"), 10);
    h.name = Some((NameKind::History, "old-tv".to_owned()));
    inv.apply(&[o, h], 10);
    assert!(inv.get(&key_mac(A)).unwrap().name_conflict().is_none());
}

/// REQ: DSC-925 - once the router's name matches the local record (same first label, any case),
/// the conflict mark clears.
#[test]
fn dsc_925_conflict_cleared_when_router_matches() {
    let local = [("new-name.home.arpa", "A", "192.0.2.38")];
    let mut inv = Inventory::new(0);
    thread::tick(&mut inv, &dsc_925_providers("old-name", &local), 100);
    assert!(inv.get(&key_mac(A)).unwrap().name_conflict().is_some());
    thread::tick(&mut inv, &dsc_925_providers("New-Name", &local), 200);
    let e = inv.get(&key_mac(A)).unwrap();
    assert!(e.name_conflict().is_none(), "{:?}", e.names);
    assert_eq!(e.display_name().unwrap().kind, NameKind::LocalRecord);
}

/// REQ: DSC-925 - a name keeps when its value last changed, apart from when it was last seen.
#[test]
fn dsc_925_name_change_time_kept() {
    let mut inv = Inventory::new(0);
    let mut o = obs(Source::Router, Some(A), Some("192.0.2.38"), 100);
    o.name = Some((NameKind::RouterAlias, "tv".to_owned()));
    o.name_origin = Some("gateway".to_owned());
    inv.apply(std::slice::from_ref(&o), 100);
    o.seen = 200;
    inv.apply(std::slice::from_ref(&o), 200);
    let n = inv
        .get(&key_mac(A))
        .unwrap()
        .display_name()
        .unwrap()
        .clone();
    assert_eq!((n.changed, n.seen), (100, 200), "seen again, not changed");
    o.seen = 300;
    o.name = Some((NameKind::RouterAlias, "living-room-tv".to_owned()));
    inv.apply(std::slice::from_ref(&o), 300);
    let n = inv
        .get(&key_mac(A))
        .unwrap()
        .display_name()
        .unwrap()
        .clone();
    assert_eq!(
        (n.label.as_str(), n.changed, n.seen),
        ("living-room-tv", 300, 300)
    );
    // The local record keeps its time the same way.
    let providers = dsc_925_providers("living-room-tv", &[("tv.home.arpa", "A", "192.0.2.38")]);
    thread::tick(&mut inv, &providers, 400);
    thread::tick(&mut inv, &providers, 500);
    let e = inv.get(&key_mac(A)).unwrap().clone();
    let local = e
        .names
        .iter()
        .find(|n| n.kind == NameKind::LocalRecord)
        .unwrap();
    assert_eq!((local.changed, local.seen), (400, 500));
    // Both times survive a save and a load.
    let back = store::from_json(&store::to_json(&inv).unwrap()).unwrap();
    assert_eq!(back.get(&key_mac(A)).unwrap().names, e.names);
}

/// REQ: DSC-925 - a name an older build saved has no times: it reads as not known (0).
#[test]
fn dsc_925_older_inventory_name_reads_unknown() {
    let n: NameEntry =
        serde_json::from_str(r#"{"kind":"router_alias","label":"tv","origin":"gateway"}"#).unwrap();
    assert_eq!((n.changed, n.seen), (0, 0));
    let k: NameKind = serde_json::from_str(r#""local_record""#).unwrap();
    assert_eq!(k, NameKind::LocalRecord);
    assert_eq!(
        serde_json::to_string(&NameKind::DnsPtr).unwrap(),
        r#""dns_ptr""#
    );
    assert_eq!(
        serde_json::to_string(&NameKind::DhcpHostname).unwrap(),
        r#""dhcp_hostname""#
    );
    assert_eq!((n.changed, n.seen, n.confirmed), (0, 0, 0));
}

/// REQ: DSC-925 (T44.7) — a router name (`router_alias`) whose only source is the router is
/// marked stale when a newer DHCP hostname or mDNS name arrives for the same non-randomised MAC.
#[test]
fn dsc_925_a_contradicted_router_name_is_stale() {
    let mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    // 1. Contradicted by a newer DHCP hostname; routine router polls (`seen`) do not clear it.
    let mut inv = Inventory::new(0);
    let mut r = obs(Source::Router, Some(mac), Some("192.168.1.40"), 100);
    r.name = Some((NameKind::RouterAlias, "old-nas".to_owned()));
    r.name_origin = Some("udm".to_owned());
    inv.apply(&[r], 100);
    let mut d = obs(Source::Dhcp, Some(mac), Some("192.168.1.40"), 200);
    d.name = Some((NameKind::DhcpHostname, "new-nas".to_owned()));
    inv.apply(&[d], 200);
    let mut r_poll = obs(Source::Router, Some(mac), Some("192.168.1.40"), 260);
    r_poll.name = Some((NameKind::RouterAlias, "old-nas".to_owned()));
    r_poll.name_origin = Some("udm".to_owned());
    inv.apply(&[r_poll], 260);
    let e = inv.get(&key_mac(mac)).unwrap();
    let shown = e.display_name().unwrap();
    assert_eq!(shown.kind, NameKind::DhcpHostname);
    assert_eq!(shown.label, "new-nas");
    let stale = e.stale_router_name().expect("router name is stale");
    assert_eq!(stale.shown.label, "new-nas");
    assert_eq!(stale.router.label, "old-nas");
    assert_eq!(stale.router.confirmed_at(), 100);
    let (c_shown, c_other) = e.name_conflict().expect("name conflict");
    assert_eq!(c_shown.label, "new-nas");
    assert_eq!(c_other.label, "old-nas");
    assert!(
        e.names
            .iter()
            .any(|n| n.kind == NameKind::RouterAlias && n.label == "old-nas")
    );

    // 2. Contradicted by a newer mDNS name attached via current IP to the same non-randomised MAC.
    let mut inv_mdns = Inventory::new(0);
    let mut rm = obs(Source::Router, Some(mac), Some("192.168.1.41"), 100);
    rm.name = Some((NameKind::RouterAlias, "old-printer".to_owned()));
    inv_mdns.apply(&[rm], 100);
    let mut m = obs(Source::Mdns, None, Some("192.168.1.41"), 200);
    m.name = Some((NameKind::Mdns, "new-printer".to_owned()));
    inv_mdns.apply(&[m], 200);
    let em = inv_mdns.get(&key_mac(mac)).unwrap();
    assert_eq!(em.display_name().unwrap().kind, NameKind::Mdns);
    assert_eq!(em.display_name().unwrap().label, "new-printer");
    let sm = em.stale_router_name().expect("stale via mdns");
    assert_eq!(sm.router.label, "old-printer");
    assert_eq!(sm.router.confirmed_at(), 100);

    // 3. Simultaneous initial observations at the same timestamp are not stale.
    let mut inv_same = Inventory::new(0);
    let mut rs = obs(Source::Router, Some(mac), Some("192.168.1.42"), 100);
    rs.name = Some((NameKind::RouterAlias, "router-name".to_owned()));
    let mut ds = obs(Source::Dhcp, Some(mac), Some("192.168.1.42"), 100);
    ds.name = Some((NameKind::DhcpHostname, "dhcp-name".to_owned()));
    inv_same.apply(&[rs, ds], 100);
    let es = inv_same.get(&key_mac(mac)).unwrap();
    assert!(es.stale_router_name().is_none());
    assert_eq!(es.display_name().unwrap().kind, NameKind::RouterAlias);
}

/// REQ: DSC-925 (T44.7) — confirming or changing the router's name after the newer evidence
/// clears the stale marker and restores the router name, surviving save/load.
#[test]
fn dsc_925_router_name_confirmed_after_newer_evidence_is_not_stale() {
    let mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x56];
    let mut inv = Inventory::new(0);
    let mut r = obs(Source::Router, Some(mac), Some("192.168.1.43"), 100);
    r.name = Some((NameKind::RouterAlias, "old-nas".to_owned()));
    r.name_origin = Some("udm".to_owned());
    let mut d = obs(Source::Dhcp, Some(mac), Some("192.168.1.43"), 200);
    d.name = Some((NameKind::DhcpHostname, "new-nas".to_owned()));
    inv.apply(&[r], 100);
    inv.apply(&[d], 200);
    assert!(
        inv.get(&key_mac(mac))
            .unwrap()
            .stale_router_name()
            .is_some()
    );

    // (a) Explicit confirmation via Inventory::confirm_router_name.
    assert!(inv.confirm_router_name(&key_mac(mac), 300));
    let e = inv.get(&key_mac(mac)).unwrap();
    assert!(e.stale_router_name().is_none());
    assert_eq!(e.display_name().unwrap().kind, NameKind::RouterAlias);
    assert_eq!(e.display_name().unwrap().confirmed_at(), 300);
    let back = store::from_json(&store::to_json(&inv).unwrap()).unwrap();
    assert_eq!(
        back.get(&key_mac(mac))
            .unwrap()
            .display_name()
            .unwrap()
            .confirmed_at(),
        300
    );

    // (b) Explicit confirmation via Observation::name_confirmed after newer mDNS evidence.
    let mut m = obs(Source::Mdns, Some(mac), Some("192.168.1.43"), 400);
    m.name = Some((NameKind::Mdns, "mdns-nas".to_owned()));
    inv.apply(&[m], 400);
    assert!(
        inv.get(&key_mac(mac))
            .unwrap()
            .stale_router_name()
            .is_some()
    );
    let mut rc = obs(Source::Router, Some(mac), Some("192.168.1.43"), 500);
    rc.name = Some((NameKind::RouterAlias, "old-nas".to_owned()));
    rc.name_origin = Some("udm".to_owned());
    rc.name_confirmed = true;
    inv.apply(&[rc], 500);
    assert!(
        inv.get(&key_mac(mac))
            .unwrap()
            .stale_router_name()
            .is_none()
    );

    // (c) Router updates its label after newer evidence.
    let mut m2 = obs(Source::Mdns, Some(mac), Some("192.168.1.43"), 600);
    m2.name = Some((NameKind::Mdns, "mdns-nas-2".to_owned()));
    inv.apply(&[m2], 600);
    assert!(
        inv.get(&key_mac(mac))
            .unwrap()
            .stale_router_name()
            .is_some()
    );
    let mut ru = obs(Source::Router, Some(mac), Some("192.168.1.43"), 700);
    ru.name = Some((NameKind::RouterAlias, "office-nas".to_owned()));
    ru.name_origin = Some("udm".to_owned());
    inv.apply(&[ru], 700);
    let e = inv.get(&key_mac(mac)).unwrap();
    assert!(e.stale_router_name().is_none());
    assert_eq!(e.display_name().unwrap().label, "office-nas");
}

/// REQ: DSC-925 (T44.7) — a person-set name (configured client name or Home Assistant user name)
/// is never displaced by newer DHCP or mDNS evidence.
#[test]
fn dsc_925_person_set_name_is_never_displaced() {
    let mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x57];
    for kind in [NameKind::ClientName, NameKind::HaUser] {
        let mut inv = Inventory::new(0);
        let mut p = obs(kind.source(), Some(mac), Some("192.168.1.44"), 50);
        p.name = Some((kind, "Studio Mac".to_owned()));
        let mut r = obs(Source::Router, Some(mac), Some("192.168.1.44"), 100);
        r.name = Some((NameKind::RouterAlias, "old-mac".to_owned()));
        let mut d = obs(Source::Dhcp, Some(mac), Some("192.168.1.44"), 200);
        d.name = Some((NameKind::DhcpHostname, "new-mac".to_owned()));
        inv.apply(&[p], 50);
        inv.apply(&[r], 100);
        inv.apply(&[d], 200);
        let e = inv.get(&key_mac(mac)).unwrap();
        assert!(e.stale_router_name().is_none(), "{kind:?}");
        assert_eq!(e.display_name().unwrap().kind, kind);
        assert_eq!(e.display_name().unwrap().label, "Studio Mac");
    }
}

/// REQ: DSC-925 (T44.7) — locally administered (randomised) MACs and IP-only entries never match
/// the stale-router-name rule.
#[test]
fn dsc_925_randomised_mac_never_matches_stale_router_name() {
    let rand_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x58];
    let mut inv = Inventory::new(0);
    let mut r = obs(Source::Router, Some(rand_mac), Some("192.168.1.45"), 100);
    r.name = Some((NameKind::RouterAlias, "old-phone".to_owned()));
    let mut d = obs(Source::Dhcp, Some(rand_mac), Some("192.168.1.45"), 200);
    d.name = Some((NameKind::DhcpHostname, "new-phone".to_owned()));
    inv.apply(&[r], 100);
    inv.apply(&[d], 200);
    let e = inv.get(&key_mac(rand_mac)).unwrap();
    assert!(e.randomized);
    assert!(e.stale_router_name().is_none());
    assert_eq!(e.display_name().unwrap().label, "old-phone");

    // IP-only entry also never matches.
    let mut inv_ip = Inventory::new(0);
    let mut ri = obs(Source::Router, None, Some("192.168.1.46"), 100);
    ri.name = Some((NameKind::RouterAlias, "old-ip".to_owned()));
    let mut mi = obs(Source::Mdns, None, Some("192.168.1.46"), 200);
    mi.name = Some((NameKind::Mdns, "new-ip".to_owned()));
    inv_ip.apply(&[ri], 100);
    inv_ip.apply(&[mi], 200);
    let ei = inv_ip.get(&Key::Ip(ip("192.168.1.46"))).unwrap();
    assert!(ei.stale_router_name().is_none());
    assert_eq!(ei.display_name().unwrap().label, "old-ip");
}

#[test]
fn dsc_008_parse_mac_rejects_malformed() {
    assert_eq!(parse_mac("00-11-22-33-44-55"), Some(A));
    assert!(parse_mac("00:11:22:33:44").is_none());
    assert!(parse_mac("0:11:22:33:44:55").is_none());
    assert!(parse_mac("zz:11:22:33:44:55").is_none());
}

#[test]
fn dsc_008_restore_enforces_caps() {
    let entries: Vec<Entry> = (1..=5_000u32)
        .map(|i| {
            let mut e = Entry::new(key_mac(mac_n(i)), 1);
            e.last_seen = u64::from(i);
            e
        })
        .collect();
    let inv = Inventory::restore(entries, Vec::new(), Vec::new(), 0);
    assert_eq!(inv.len(), MAX_MAC_ENTRIES);
}

/// REQ: DSC-011 — a muted default-community finding is hidden like the others (ADR-909).
#[test]
fn dsc_011_default_community_finding_is_muteable() {
    let mut e = Entry::new(key_mac(A), 1);
    e.default_community = true;
    let mut inv = Inventory::restore(vec![e], Vec::new(), Vec::new(), 0);
    assert_eq!(
        inv.visible_findings(&key_mac(A), 0),
        vec![FindingKind::DefaultCommunity]
    );
    inv.mute(key_mac(A), FindingKind::DefaultCommunity, None);
    assert_eq!(
        inv.visible_findings(&key_mac(A), 0),
        Vec::<FindingKind>::new()
    );
}

/// REQ: DSC-001, OPS-008, ADR-907 (T51.5) — own DHCPv4 leases are a class 1 inventory source
/// (`Source::Dhcp`), SNMP-eligible, with `NameKind::DhcpHostname`, expire cleanly when gone, and
/// skip the node's probe MAC.
#[test]
fn dsc_001_ops_008_dhcp_source_is_class_1_and_skips_probe_mac() {
    assert_eq!(Source::Dhcp.class(), Some(1));
    assert!(Source::Dhcp.is_current());
    assert_eq!(Source::Dhcp.bit(), 0x400);

    crate::dhcp::probe::register_probe_mac("inv-probe-node");
    let p_mac_str = crate::dhcp::probe::format_mac(crate::dhcp::probe::probe_mac("inv-probe-node"));
    let mut leases: Leases = HashMap::new();
    let live_ip = Ipv4Addr::new(192, 0, 2, 120);
    leases.insert(
        live_ip,
        Lease {
            mac: "aa:bb:cc:dd:ee:01".into(),
            ip: live_ip,
            hostname: Some("desk-printer".into()),
            expires: 500,
            router: Some("node-a".into()),
            offline: false,
            ipv6: Vec::new(),
        },
    );
    let probe_ip = Ipv4Addr::new(192, 0, 2, 121);
    leases.insert(
        probe_ip,
        Lease {
            mac: p_mac_str,
            ip: probe_ip,
            hostname: Some("probe".into()),
            expires: 500,
            router: Some("node-a".into()),
            offline: false,
            ipv6: Vec::new(),
        },
    );

    let providers = thread::Providers {
        dhcp: Some(Arc::new(ArcSwap::from_pointee(leases))),
        ..Default::default()
    };
    let mut inv = Inventory::new(0);
    thread::tick(&mut inv, &providers, 100);
    assert_eq!(inv.len(), 1, "probe MAC must not create an inventory entry");
    let m = parse_mac("aa:bb:cc:dd:ee:01").unwrap();
    let e = inv.get(&key_mac(m)).unwrap();
    assert_eq!(e.current().unwrap().source, Source::Dhcp);
    assert_eq!(e.current().unwrap().ip, IpAddr::V4(live_ip));
    assert!(inv.snmp_eligible_address(IpAddr::V4(live_ip)));
    assert_eq!(e.display_name().unwrap().kind, NameKind::DhcpHostname);
    assert_eq!(e.display_name().unwrap().label, "desk-printer");

    // Once the lease disappears and exceeds ROUTER_MAX_AGE_SECS, the class 1 binding expires.
    let empty_providers = thread::Providers {
        dhcp: Some(Arc::new(ArcSwap::from_pointee(HashMap::new()))),
        ..Default::default()
    };
    thread::tick(
        &mut inv,
        &empty_providers,
        100 + thread::ROUTER_MAX_AGE_SECS + 1,
    );
    assert!(!inv.snmp_eligible_address(IpAddr::V4(live_ip)));
}

fn ptr_query(qname: &str, dnssec_ok: bool) -> Vec<u8> {
    use wrendns_proto::{NameBuf, rtype};
    let wire = NameBuf::from_presentation(qname).unwrap();
    let mut msg = vec![
        0x12,
        0x34,
        0x01,
        0x00,
        0x00,
        0x01,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        u8::from(dnssec_ok),
    ];
    msg.extend_from_slice(wire.as_wire());
    msg.extend_from_slice(&rtype::PTR.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    if dnssec_ok {
        // Minimal OPT pseudo-record with DO bit set (RFC 3225).
        msg.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0]);
    }
    msg
}

fn insert_ptr(
    cache: &wrendns_cache::Cache,
    qname: &str,
    target: Option<&str>,
    rc: u16,
    ttl: u32,
    view_do: (u16, bool),
    now: std::time::Instant,
) {
    use wrendns_cache::CacheKey;
    use wrendns_proto::{NameBuf, ResponseBuilder, parse_query, rtype};
    let (view, dnssec_ok) = view_do;
    let req = ptr_query(qname, dnssec_ok);
    let q = parse_query(&req).unwrap();
    let mut out = [0u8; 512];
    let mut b = ResponseBuilder::new(&q, &mut out, rc).unwrap();
    if let Some(t) = target {
        let name = NameBuf::from_presentation(t).unwrap();
        b.answer_rdata(None, rtype::PTR, ttl, name.as_wire())
            .unwrap();
    } else if rc == 0 || rc == 3 {
        let zone = NameBuf::from_presentation("1.168.192.in-addr.arpa.").unwrap();
        let mut rdata = Vec::new();
        rdata.extend_from_slice(NameBuf::from_presentation("ns.lan.").unwrap().as_wire());
        rdata.extend_from_slice(NameBuf::from_presentation("hm.lan.").unwrap().as_wire());
        for v in [1u32, 3600, 600, 86_400, ttl] {
            rdata.extend_from_slice(&v.to_be_bytes());
        }
        b.authority_rdata(&zone, rtype::SOA, ttl, &rdata).unwrap();
    }
    let len = b.finish(None).unwrap();
    let key = CacheKey::new(&q, q.qname.hash64(1), view);
    cache
        .insert(&key, &q, out.get(..len).unwrap(), now)
        .unwrap();
}

/// REQ: DSC-925 (T44.8) — fresh cached PTR answers for local IPv4 and IPv6 ULA addresses populate
/// `dns_ptr` without mutating cache counters, rank above `router_alias` (triggering a conflict
/// mark), and remain below `local_record`.
#[test]
fn dsc_925_ptr_name_from_the_cache() {
    use crate::discovery::local_names::{LocalNames, ptr_name_from_wire, reverse_name};
    use wrendns_cache::{Cache, CachePolicy};
    let cache = Arc::new(Cache::new(CachePolicy::default()));
    let now_inst = std::time::Instant::now();
    let v4: IpAddr = "192.168.1.25".parse().unwrap();
    let v6: IpAddr = "fd00::25".parse().unwrap();
    let rev4 = reverse_name(v4);
    let rev6 = reverse_name(v6);

    insert_ptr(
        &cache,
        &rev4,
        Some("z-other.lan."),
        0,
        300,
        (1, true),
        now_inst,
    );
    insert_ptr(
        &cache,
        &rev4,
        Some("printer.lan."),
        0,
        300,
        (0, false),
        now_inst,
    );
    insert_ptr(
        &cache,
        &rev6,
        Some("printer-v6.lan."),
        0,
        300,
        (0, false),
        now_inst,
    );

    let mut leases: Leases = HashMap::new();
    leases.insert(
        Ipv4Addr::new(192, 168, 1, 25),
        Lease {
            mac: "00:11:22:33:44:55".to_owned(),
            ip: Ipv4Addr::new(192, 168, 1, 25),
            hostname: Some("old-router-name".to_owned()),
            expires: 0,
            router: Some("gateway".to_owned()),
            offline: false,
            ipv6: Vec::new(),
        },
    );
    let providers = thread::Providers {
        routers: Some(Arc::new(ArcSwap::from_pointee(leases))),
        cache: Some(Arc::clone(&cache)),
        ..Default::default()
    };
    let mut inv = Inventory::new(0);
    let mut o6 = obs(Source::Router, Some(B), Some("fd00::25"), 100);
    o6.name = Some((NameKind::RouterAlias, "old-v6".to_owned()));
    inv.apply(&[o6], 100);
    thread::tick(&mut inv, &providers, 100);

    let e4 = inv.get(&key_mac(A)).unwrap();
    assert_eq!(e4.display_name().unwrap().kind, NameKind::DnsPtr);
    assert_eq!(e4.display_name().unwrap().label, "printer.lan");
    let (shown, other) = e4
        .name_conflict()
        .expect("dns_ptr vs router_alias conflict");
    assert_eq!(shown.label, "printer.lan");
    assert_eq!(other.label, "old-router-name");

    let e6 = inv.get(&key_mac(B)).unwrap();
    assert_eq!(e6.display_name().unwrap().kind, NameKind::DnsPtr);
    assert_eq!(e6.display_name().unwrap().label, "printer-v6.lan");

    let stats = cache.stats();
    assert_eq!((stats.hits, stats.misses), (0, 0), "peek must not count");

    // LocalRecord still outranks DnsPtr.
    let local = LocalNames::from_parts([("local-printer.lan", "A", "192.168.1.25")], []);
    let with_local = thread::Providers {
        local_names: Some(Arc::new(ArcSwap::from_pointee(local))),
        ..providers
    };
    thread::tick(&mut inv, &with_local, 160);
    let e4 = inv.get(&key_mac(A)).unwrap();
    assert_eq!(e4.display_name().unwrap().kind, NameKind::LocalRecord);
    assert_eq!(e4.display_name().unwrap().label, "local-printer.lan");

    // Verify compression pointer decoding in PTR RDATA (`host.<qname>` pointer to offset 12).
    let req = ptr_query("25.1.168.192.in-addr.arpa", false);
    let mut comp = req.clone();
    *comp.get_mut(2).unwrap() = 0x81;
    *comp.get_mut(7).unwrap() = 1;
    comp.extend_from_slice(&[0xc0, 0x0c, 0, 12, 0, 1, 0, 0, 0, 60, 0, 7, 4]);
    comp.extend_from_slice(b"host");
    comp.extend_from_slice(&[0xc0, 0x0c]);
    assert_eq!(
        ptr_name_from_wire(&comp).as_deref(),
        Some("host.25.1.168.192.in-addr.arpa")
    );
}

/// REQ: DSC-925 (T44.8) — with no cached PTR answer, the inventory sets no `dns_ptr` name and
/// sends zero upstream queries.
#[test]
fn dsc_925_ptr_no_cached_answer_sends_no_query() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use wrendns_cache::{Cache, CachePolicy};
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(std::time::Duration::from_millis(20)))
        .unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let (s_cnt, s_done) = (Arc::clone(&seen), Arc::clone(&done));
    let counter = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while !s_done.load(Ordering::Acquire) {
            if sock.recv_from(&mut buf).is_ok() {
                s_cnt.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    let mut leases: Leases = HashMap::new();
    leases.insert(
        Ipv4Addr::new(192, 168, 1, 30),
        Lease {
            mac: "00:11:22:33:44:55".to_owned(),
            ip: Ipv4Addr::new(192, 168, 1, 30),
            hostname: Some("router-only".to_owned()),
            expires: 0,
            router: Some("gateway".to_owned()),
            offline: false,
            ipv6: Vec::new(),
        },
    );
    let providers = thread::Providers {
        routers: Some(Arc::new(ArcSwap::from_pointee(leases))),
        cache: Some(Arc::new(Cache::new(CachePolicy::default()))),
        ..Default::default()
    };
    let mut inv = Inventory::new(0);
    thread::tick(&mut inv, &providers, 100);
    done.store(true, Ordering::Release);
    counter.join().unwrap();

    assert_eq!(seen.load(Ordering::Acquire), 0);
    let e = inv.get(&key_mac(A)).unwrap();
    assert!(e.names.iter().all(|n| n.kind != NameKind::DnsPtr));
    assert_eq!(e.display_name().unwrap().label, "router-only");
}

/// REQ: DSC-925 (T44.8) — expired entries, negative responses (NXDOMAIN/NODATA/SERVFAIL), and
/// non-local addresses (public, loopback) never populate `dns_ptr`.
#[test]
fn dsc_925_ptr_expired_and_negative_set_no_name() {
    use crate::discovery::local_names::{cached_ptrs, reverse_name};
    use std::time::{Duration, Instant};
    use wrendns_cache::{Cache, CachePolicy};
    let cache = Cache::new(CachePolicy::default());
    let t0 = Instant::now();
    let expiring: IpAddr = "192.168.1.40".parse().unwrap();
    let nxd: IpAddr = "192.168.1.41".parse().unwrap();
    let nodata: IpAddr = "192.168.1.42".parse().unwrap();
    let servfail: IpAddr = "192.168.1.43".parse().unwrap();
    let public_ip: IpAddr = "8.8.8.8".parse().unwrap();
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();

    insert_ptr(
        &cache,
        &reverse_name(expiring),
        Some("box.lan."),
        0,
        30,
        (0, false),
        t0,
    );
    insert_ptr(&cache, &reverse_name(nxd), None, 3, 300, (0, false), t0);
    insert_ptr(&cache, &reverse_name(nodata), None, 0, 300, (0, false), t0);
    insert_ptr(&cache, &reverse_name(servfail), None, 2, 5, (0, false), t0);
    insert_ptr(
        &cache,
        &reverse_name(public_ip),
        Some("dns.google."),
        0,
        300,
        (0, false),
        t0,
    );
    insert_ptr(
        &cache,
        &reverse_name(loopback),
        Some("localhost."),
        0,
        300,
        (0, false),
        t0,
    );

    let all = [expiring, nxd, nodata, servfail, public_ip, loopback];
    let fresh = cached_ptrs(&all, &cache, t0 + Duration::from_secs(10));
    assert_eq!(fresh.get(&expiring).map(String::as_str), Some("box.lan"));
    assert_eq!(fresh.len(), 1, "{fresh:?}");

    let after = cached_ptrs(&all, &cache, t0 + Duration::from_secs(31));
    assert!(after.is_empty(), "expired PTR must not be used: {after:?}");
}

/// REQ: DSC-919 (T46.1) — `Inventory::alerts_snapshot` filters muted findings, respects the 10-min
/// rolling window for `new_devices_burst`, includes `conflict_ip`, hides device names at level 1,
/// and returns empty/disabled at level 2 and above.
#[test]
fn dsc_919_t46_1_inventory_alerts_snapshot_privacy_and_window() {
    let base = 1_700_000_000u64;
    let mut inv = Inventory::new(base - 200_000);
    // One old new_device (> 10 minutes ago).
    inv.apply(
        &[obs(
            Source::Router,
            Some(A),
            Some("198.51.100.1"),
            base - 601,
        )],
        base - 601,
    );
    // Two conflicting MACs on the same IP within 10 minutes, one named.
    let mut o1 = obs(Source::Router, Some(B), Some("198.51.100.10"), base - 100);
    o1.name = Some((NameKind::RouterAlias, "printer".to_owned()));
    let c = [0x00, 0x11, 0x22, 0x33, 0x44, 0x77];
    let o2 = obs(Source::Router, Some(c), Some("198.51.100.10"), base - 90);
    inv.apply(&[o1, o2], base - 90);
    // Muted new device should not count.
    inv.mute(key_mac(c), FindingKind::NewDevice, None);

    let l0 = crate::discovery::runtime::inventory_alerts_snapshot(&inv, 0, base);
    assert!(l0.enabled);
    assert_eq!(l0.privacy_level, 0);
    assert_eq!(l0.ip_conflicts.len(), 2);
    assert_eq!(
        l0.ip_conflicts.first().and_then(|c| c.address.as_deref()),
        Some("198.51.100.10")
    );
    assert!(
        l0.ip_conflicts
            .iter()
            .any(|c| c.name.as_deref() == Some("printer"))
    );
    assert_eq!(l0.new_devices_10m, 1, "old and muted excluded");

    let l1 = crate::discovery::runtime::inventory_alerts_snapshot(&inv, 1, base);
    assert!(l1.enabled);
    assert_eq!(l1.privacy_level, 1);
    assert!(
        l1.ip_conflicts.iter().all(|c| c.name.is_none()),
        "level 1 must omit device names: {:?}",
        l1.ip_conflicts
    );

    // Muting IpConflict removes that entry.
    inv.mute(key_mac(B), FindingKind::IpConflict, None);
    assert_eq!(
        crate::discovery::runtime::inventory_alerts_snapshot(&inv, 0, base)
            .ip_conflicts
            .len(),
        1
    );

    for level in [2u8, 3] {
        let hi = crate::discovery::runtime::inventory_alerts_snapshot(&inv, level, base);
        assert!(!hi.enabled);
        assert_eq!(hi.ip_conflicts, []);
        assert_eq!(hi.new_devices_10m, 0);
    }

    // Sweeping past CONFLICT_HOLD_SECS clears conflict_ip.
    inv.sweep(base + CONFLICT_HOLD_SECS + 100, 86_400, 86_400);
    assert_eq!(
        crate::discovery::runtime::inventory_alerts_snapshot(
            &inv,
            0,
            base + CONFLICT_HOLD_SECS + 100
        )
        .ip_conflicts,
        []
    );
}

fn claim(id: &str, at: &str, mac: Option<[u8; 6]>) -> CompanionClaim {
    CompanionClaim {
        id: id.to_owned(),
        ip: ip(at),
        mac,
    }
}

/// REQ: API-917, DSC-008 (ADR-1237; design section 4) - a companion is one device: with a MAC from the start,
/// joined by mDNS and hours later by the gateway, and no new device beside its approval.
#[test]
fn api_917_a_companion_is_one_device() {
    const M: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x80];
    let mut inv = Inventory::default();
    inv.set_companion_claims(&[claim("films-app", "192.168.1.80", Some(M))], 100);
    inv.apply(&[obs(Source::Mdns, None, Some("192.168.1.80"), 110)], 110);
    let r = inv.apply(
        &[obs(Source::Router, Some(M), Some("192.168.1.80"), 9_000)],
        9_000,
    );
    assert!(r.new_devices.is_empty(), "the admin approved it");
    let e = inv.get(&key_mac(M)).unwrap();
    assert!(!e.new_device);
    // A new address: the claim leaves the old one at once.
    inv.set_companion_claims(&[claim("films-app", "192.168.1.81", Some(M))], 9_100);
    let e = inv.get(&key_mac(M)).unwrap();
    let claims: Vec<IpAddr> = e
        .addrs
        .iter()
        .filter(|b| b.source == Source::Companion)
        .map(|b| b.ip)
        .collect();
    assert_eq!(claims, [ip("192.168.1.81")]);
    inv.set_companion_claims(&[], 9_200);
    let e = inv.get(&key_mac(M)).unwrap();
    assert!(e.addrs.iter().all(|b| b.source != Source::Companion));
}

/// REQ: API-917 (ADR-1237 point 20) - a companion that states another device's MAC doesn't make that device a known
/// one.
#[test]
fn api_917_a_stated_mac_hides_no_new_device() {
    const M: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x82];
    let mut inv = Inventory::default();
    inv.set_companion_claims(&[claim("films-app", "192.168.1.80", Some(M))], 100);
    inv.apply(&[obs(Source::Mdns, None, Some("192.168.1.80"), 110)], 110);
    let seen = |at: u64| obs(Source::Router, Some(M), Some("192.168.1.90"), at);
    let r = inv.apply(&[seen(9_000)], 9_000);
    assert_eq!(r.new_devices, [key_mac(M)]);
    assert!(inv.get(&key_mac(M)).unwrap().new_device);
    let r = inv.apply(&[seen(9_100)], 9_100);
    assert!(r.new_devices.is_empty(), "once");
}

/// REQ: API-917, DSC-008 (section 4 points 3 and 4) - without a MAC the entry goes by its address, and moves with
/// it instead of leaving a second one.
#[test]
fn api_917_an_entry_without_a_mac_moves_with_the_companion() {
    const M: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x81];
    let mut inv = Inventory::default();
    inv.set_companion_claims(&[claim("films-app", "192.168.1.80", None)], 100);
    assert!(inv.get(&Key::Ip(ip("192.168.1.80"))).is_some());
    inv.set_companion_claims(&[claim("films-app", "192.168.1.81", None)], 200);
    assert!(inv.get(&Key::Ip(ip("192.168.1.80"))).is_none());
    let e = inv.get(&Key::Ip(ip("192.168.1.81"))).unwrap();
    assert_eq!(e.addrs.len(), 1);
    // The gateway names the MAC later: one device still.
    inv.apply(
        &[obs(Source::Router, Some(M), Some("192.168.1.81"), 300)],
        300,
    );
    assert!(inv.get(&Key::Ip(ip("192.168.1.81"))).is_none());
    assert!(inv.get(&key_mac(M)).is_some());
}
