// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-906, DSC-918, DSC-922 (T31.9b fourth review; ADR-1118 note (m)) - the attribute
//! classification is exhaustive: every key the adapters, the inventory behind them and a
//! `wren_app` report produce is listed once, and a key in no list is a name.

#![allow(clippy::too_many_lines)]

use std::collections::{BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::sync::Arc;

use serde_json::{Map, Value, json};
use wrendns_config::SnmpTable;

use super::*;
use crate::cmdb::adapters::{
    NetRow, NodeRow, WorkloadRow, batch_from_observations, from_cluster, from_config,
    from_lease_view, from_networks, from_queries, from_workloads,
};
use crate::cmdb::feed::{Ctx, Feed, Producer};
use crate::cmdb::model::{Record, SourceBatch, kind_of};
use crate::discovery::inventory::{Hint, NameKind, Observation as InvObs, Source};

const NOW: u64 = 1_800_000_000;
const AT: i64 = 1_800_000_000;

/// Every key of a map, at any depth (inside lists too).
fn keys_of(m: &Map<String, Value>, out: &mut BTreeSet<String>) {
    for (k, v) in m {
        out.insert(k.clone());
        keys_in(v, out);
    }
}

fn keys_in(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(o) => keys_of(o, out),
        Value::Array(a) => a.iter().for_each(|x| keys_in(x, out)),
        _ => {}
    }
}

/// The SNMP poller's observations of the two walk fixtures (a switch with LLDP and a gateway).
fn snmp_observations() -> Vec<InvObs> {
    use crate::discovery::snmp_fixtures::{Clock, FakeMib, GATEWAY, SWITCH};
    use crate::discovery::snmp_job::{AuthSpec, Secret, SnmpRequest};
    use crate::discovery::snmp_tables::{Context, InfraSet, interpret};
    let subnets: Vec<crate::discovery::sources::Ipv4Subnet> = ["10.0.10.0/24", "192.168.20.0/24"]
        .iter()
        .filter_map(|s| crate::discovery::sources::Ipv4Subnet::parse(s))
        .collect();
    let infra = InfraSet::default();
    let mut out = Vec::new();
    for (agent, walk) in [("core-switch", SWITCH), ("gateway", GATEWAY)] {
        let clock = Clock::new();
        let mut mib = FakeMib::from_walk(walk, &clock);
        let req = SnmpRequest {
            agent: agent.into(),
            address: Ipv4Addr::new(10, 0, 0, 1),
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
        let cx = Context {
            agent,
            subnets: &subnets,
            infra: &infra,
            now: NOW,
        };
        out.extend(interpret(&rows, &cx).observations);
    }
    out
}

/// UniFi's three reads: its own devices (with ports, LLDP and a serial), the clients' fields
/// (a wired port, an access point, a VLAN and the network's name) and the history.
fn unifi_observations() -> (Vec<InvObs>, Vec<InvObs>, Vec<InvObs>) {
    use crate::discovery::reads::{all_users, client_fields, devices};
    let answer = json!({ "data": [
        {
            "_id": "64ab", "mac": "aa:bb:cc:00:00:01", "ip": "192.168.1.2", "name": "office-switch",
            "type": "usw", "serial": "SN-12345678", "model": "USW-24", "version": "7.1.2",
            "uplink": { "port_idx": 24 },
            "lldp_table": [ { "chassis_id": "aa:bb:cc:00:00:09", "chassis_name": "gateway", "port_id": "eth3", "local_port_idx": 24 } ],
            "port_table": [ { "port_idx": 3, "mac_table": [ { "mac": "02:00:00:00:00:01", "vlan": 20, "age": 30 } ] } ],
        },
        { "mac": "aa:bb:cc:00:00:02", "ip": "192.168.1.3", "name": "lounge-ap", "type": "uap" },
    ]});
    let dev = devices(&answer, "udm", NOW);
    let sta = json!({ "data": [
        { "mac": "02:00:00:00:00:01", "is_wired": true, "sw_mac": "aa:bb:cc:00:00:01", "sw_port": 4, "vlan": 20, "network": "IoT" },
        { "mac": "02:00:00:00:00:02", "is_wired": false, "ap_mac": "aa:bb:cc:00:00:02", "network": "Default" },
    ]});
    let users = json!({ "data": [
        { "mac": "02:00:00:00:00:02", "first_seen": 1234, "last_ip": "192.168.1.40", "last_seen": NOW, "name": "tablet" },
    ]});
    let fields = client_fields(&sta, Some(&users), &dev.device_names, NOW);
    let history = all_users(&users, "udm", NOW, 720);
    (dev.observations, fields.observations, history.observations)
}

/// An inventory observation with every field the adapter reads set, for the fields no parser
/// sets today (a hint's host name).
fn every_field() -> InvObs {
    let mut o = InvObs::new(Source::Router, NOW);
    o.mac = Some([0xaa, 0xbb, 0xcc, 0, 0, 0x42]);
    o.ip = Some("192.168.1.42".parse().unwrap());
    o.name = Some((NameKind::RouterAlias, "x".into()));
    o.vlan = Some(30);
    o.network = Some("n".into());
    o.ap = Some("a".into());
    o.port = Some("s port 1".into());
    o.lldp = vec!["l".into()];
    o.router_lldp = Some(vec!["r".into()]);
    o.hint = Some(Box::new(Hint {
        serial: Some("SN-1".into()),
        device_key: Some("k".into()),
        model: Some("m".into()),
        role: Some("r".into()),
        firmware: Some("f".into()),
        hostname: Some("h".into()),
        port_ref: Some(("k".into(), "port1".into())),
    }));
    o
}

/// The records of every source: SNMP, UniFi (devices, fields, history), Home Assistant, the
/// routers' DHCP leases (UniFi and OPNsense), mDNS, the configuration (clients, subnets,
/// upstreams, listeners), the cluster's members, the routers' and this node's networks, the
/// queries and the workloads.
fn every_batch() -> Vec<SourceBatch> {
    let mut out = Vec::new();
    out.push(batch_from_observations(
        &snmp_observations(),
        "snmp:core",
        AT,
    ));
    let (dev, fields, history) = unifi_observations();
    out.push(batch_from_observations(&dev, "unifi:udm#devices", AT));
    out.push(batch_from_observations(&fields, "unifi:udm#fields", AT));
    out.push(batch_from_observations(&history, "unifi:udm#history", AT));
    out.push(batch_from_observations(&[every_field()], "unifi:udm", AT));
    let ha = crate::discovery::sources::ha_observations(
        &[crate::routers::HaDevice {
            id: Some("dev1".into()),
            macs: vec!["aa:bb:cc:00:00:51".into()],
            name: "kitchen-hub".into(),
            curated: true,
        }],
        &HashMap::from([(
            "aa:bb:cc:00:00:51".to_owned(),
            Ipv4Addr::new(192, 168, 1, 51),
        )]),
        NOW,
    );
    out.push(batch_from_observations(&ha, "home_assistant:ha", AT));
    let mut leases = crate::devices::Leases::new();
    for (n, router) in [(61u8, "udm"), (62, "opn")] {
        let ip = Ipv4Addr::new(192, 168, 1, n);
        leases.insert(
            ip,
            crate::devices::Lease {
                mac: format!("aa:bb:cc:00:00:{n:02x}"),
                ip,
                hostname: Some(format!("host-{n}")),
                expires: 0,
                router: Some(router.to_owned()),
                offline: false,
                ipv6: Vec::new(),
            },
        );
    }
    let kinds = HashMap::from([("udm".to_owned(), "unifi"), ("opn".to_owned(), "opnsense")]);
    out.extend(from_lease_view(&leases, &kinds, AT));
    let mut mdns = crate::devices::Leases::new();
    let ip = Ipv4Addr::new(192, 168, 1, 70);
    mdns.insert(
        ip,
        crate::devices::Lease {
            mac: String::new(),
            ip,
            hostname: Some("tv.local".into()),
            expires: 0,
            router: None,
            offline: false,
            ipv6: Vec::new(),
        },
    );
    let m = crate::discovery::sources::lease_observations(&mdns, Source::Mdns, NOW);
    out.push(batch_from_observations(&m, "mdns", AT));
    let cfg = wrendns_config::Loader::new()
        .toml_str(
            "t",
            r#"
[[group]]
name = "kids"
[[client]]
name = "anna-laptop"
match = ["aa:bb:cc:00:00:09", "192.168.1.30", "id:anna-id"]
groups = ["kids"]
kind = "camera"
[[discovery.subnet]]
cidr = "192.168.1.0/24"
[[upstream]]
name = "resolver"
url = "https://dns.example/dns-query"
"#,
        )
        .load()
        .unwrap()
        .config;
    out.push(from_config(&cfg, "dns1", AT));
    out.push(from_cluster(
        &[NodeRow {
            id: "dns1".into(),
            address: "10.0.0.2:8443".into(),
            primary: true,
            version: "1.0.0".into(),
        }],
        AT,
    ));
    out.extend(from_networks(
        &[
            NetRow {
                source: "unifi:udm#networks".into(),
                name: "IoT".into(),
                cidr: "192.168.20.0/24".into(),
                vlan: Some(20),
                gateway: Some("192.168.20.1".into()),
                domain: Some("home.example".into()),
                purpose: Some("corporate".into()),
            },
            NetRow {
                source: "cluster".into(),
                name: "eth0".into(),
                cidr: "192.168.1.0/24".into(),
                vlan: None,
                gateway: None,
                domain: None,
                purpose: None,
            },
        ],
        AT,
    ));
    let client = Ipv4Addr::new(192, 168, 1, 20).to_ipv6_mapped().octets();
    out.push(from_queries(&[(client, 3)], &cfg, AT));
    out.push(from_workloads(
        &[WorkloadRow {
            namespace: "media".into(),
            kind: "deployment".into(),
            name: "jellyfin".into(),
            addresses: vec!["10.42.0.7".into()],
        }],
        AT,
    ));
    out
}

/// A `wren_app` report's observation, finished at level 0 (T42.7 builds the producer; the report's
/// fields are the observation crate's allow-list).
fn wren_app() -> wrendns_observation::Observation {
    let mut o = wrendns_observation::Observation::new(
        wrendns_observation::SourceSystem::new("wren_app").unwrap(),
        "cluster-1/link-1",
        "node-a",
        "dev_0123456789abcdef0123456789abcdef",
        AT * 1000,
        AT - AT.rem_euclid(3600),
        wrendns_observation::Kind::Full,
    );
    o.name = Some("laptop".into());
    let raw = json!({
        "hostName": {"value": "laptop", "since": "2026-11-30T10:00:00Z"},
        "serial": {"value": "C02XK1Q2JGH5", "since": "2026-11-30T10:00:00Z"},
        "os": {"family": "macOS", "version": "15.1"},
        "appVersion": "1.0.0",
        "adapters": [{"mac": {"value": "aa:bb:cc:dd:ee:01", "since": "2026-11-30T10:00:00Z",
                              "randomised": false},
                      "addresses": [{"address": "192.0.2.9", "prefixLength": 24,
                                     "since": "2026-11-30T10:00:00Z"}]}],
        "raw_truncated": true,
    });
    o.raw = raw.as_object().cloned();
    o.attrs.insert(
        wrendns_observation::record::ATTR_SERIAL_REFUSED.into(),
        Value::Bool(true),
    );
    o.attrs.insert(
        wrendns_observation::record::ATTR_APP_VERSION.into(),
        Value::String("1.0.0".into()),
    );
    o.finish().unwrap()
}

/// REQ: DSC-918 (T31.9b fourth review) - the lists: lower case, each key in one list only, and no
/// listed key is a credential at the top of a record.
#[test]
fn dsc_918_the_lists_are_disjoint_and_hold_no_credential() {
    let mut seen = BTreeSet::new();
    for k in NAME_ATTRS.iter().chain(CLEAR_ATTRS) {
        assert_eq!(*k, k.to_ascii_lowercase(), "{k} is listed in lower case");
        assert!(seen.insert(*k), "{k} is listed twice");
        assert!(!is_secret_key(k, true), "{k} is listed but is a credential");
    }
    for k in NAME_ATTRS {
        assert_eq!(class(k, true), AttrClass::Name);
    }
    for k in CLEAR_ATTRS {
        assert_eq!(class(k, true), AttrClass::Clear);
    }
}

/// REQ: DSC-906, DSC-918 (T31.9b fourth review; ADR-1118 note (m)) - every attribute key the
/// adapters produce over fixtures of every source, at any depth, and every key of the feed's
/// `attrs` and raw record for them and for a `wren_app` report, is listed as a name or as not a
/// name (none is a credential). A key added to an adapter without a class fails here.
#[test]
fn dsc_918_every_adapter_key_is_classified() {
    let batches = every_batch();
    let kinds: BTreeSet<&str> = batches.iter().map(|b| kind_of(&b.source)).collect();
    for k in [
        "snmp",
        "unifi",
        "home_assistant",
        "opnsense",
        "mdns",
        "config",
        "cluster",
        "queries",
        "k8s",
    ] {
        assert!(kinds.contains(k), "no fixture for {k}: {kinds:?}");
    }
    let records: Vec<&Record> = batches.iter().flat_map(|b| b.records.iter()).collect();
    let mut kinds_of_record = BTreeSet::new();
    let mut keys = BTreeSet::new();
    for r in &records {
        kinds_of_record.insert(format!("{:?}", r.kind));
        let m: Map<String, Value> = r.attrs.clone().into_iter().collect();
        keys_of(&m, &mut keys);
    }
    assert_eq!(
        kinds_of_record.len(),
        6,
        "every record kind: {kinds_of_record:?}"
    );
    // The fixtures reach every attribute the adapters write.
    for k in [
        "network",
        "ap",
        "port",
        "lldp",
        "serial",
        "device_key",
        "attached_owner",
        "attached_port",
        "owner",
        "port_id",
        "member_of",
        "client_ids",
        "domain",
        "gateway",
        "purpose",
        "vlan_id",
        "address",
        "protocol",
        "node",
        "version",
        "namespace",
        "hostname",
    ] {
        assert!(keys.contains(k), "no fixture writes {k}: {keys:?}");
    }
    // The feed's own output for the same records, and a `wren_app` report.
    let feed = Arc::new(Feed::default());
    feed.start("node-a", 2, 0);
    let p = Producer::new(Arc::clone(&feed), "cluster-1", "node-a");
    let nowhere = |_: std::net::IpAddr| -> Option<String> { None };
    let ctx = Ctx {
        level: 0,
        locate: &nowhere,
    };
    let mut observed = 0usize;
    for r in &records {
        if let Some(o) = p.observation(r, AT * 1000, &ctx) {
            observed += 1;
            let attrs: Map<String, Value> = o.attrs.into_iter().collect();
            keys_of(&attrs, &mut keys);
            if let Some(raw) = &o.raw {
                keys_of(raw, &mut keys);
            }
        }
    }
    assert_eq!(observed, records.len(), "every record is fed");
    let w = wren_app();
    let attrs: Map<String, Value> = w.attrs.clone().into_iter().collect();
    keys_of(&attrs, &mut keys);
    keys_of(w.raw.as_ref().unwrap(), &mut keys);
    for k in ["hostName", "appVersion", "prefixLength", "serial_refused"] {
        assert!(keys.contains(k), "the report writes {k}: {keys:?}");
    }
    let unlisted: Vec<&String> = keys.iter().filter(|k| listed(k).is_none()).collect();
    assert!(
        unlisted.is_empty(),
        "keys in no list (add each to NAME_ATTRS or CLEAR_ATTRS in privacy.rs): {unlisted:?}"
    );
    let secret: Vec<&String> = keys.iter().filter(|k| is_secret_key(k, true)).collect();
    assert!(
        secret.is_empty(),
        "an adapter writes a credential: {secret:?}"
    );
}

/// The attribute names `adapters.rs` writes as literals (`.text("x"`, `.list(`, `.num(`,
/// `.opt_text(`), outside its tests.
fn adapter_literals() -> BTreeSet<String> {
    let src = include_str!("adapters.rs");
    let code = src.split("#[cfg(test)]").next().unwrap_or(src);
    let mut out = BTreeSet::new();
    for call in [".text(", ".list(", ".num(", ".opt_text("] {
        for (at, _) in code.match_indices(call) {
            let rest = code[at + call.len()..].trim_start();
            if let Some(lit) = rest.strip_prefix('"')
                && let Some(end) = lit.find('"')
            {
                out.insert(lit[..end].to_owned());
            }
        }
    }
    out
}

/// REQ: DSC-918 (T31.9b fourth review) - a scan of `adapters.rs`: every attribute name it writes as
/// a literal is listed, so a new one cannot be added unseen even before a fixture reaches it.
#[test]
fn dsc_918_every_adapter_literal_is_classified() {
    let lits = adapter_literals();
    assert!(lits.len() >= 30, "the scan finds the literals: {lits:?}");
    for k in [
        "network",
        "member_of",
        "domain",
        "vlan_id",
        "attached_owner",
    ] {
        assert!(lits.contains(k), "the scan finds {k}: {lits:?}");
    }
    let unlisted: Vec<&String> = lits.iter().filter(|k| listed(k).is_none()).collect();
    assert!(
        unlisted.is_empty(),
        "literals in no list (add each to NAME_ATTRS or CLEAR_ATTRS): {unlisted:?}"
    );
    for k in [
        wrendns_observation::record::ATTR_SERIAL_REFUSED,
        wrendns_observation::record::ATTR_APP_VERSION,
        wrendns_observation::record::RAW_TRUNCATED,
    ] {
        assert_eq!(listed(k), Some(AttrClass::Clear), "{k}");
    }
}

/// REQ: DSC-906, DSC-918 (T31.9b fourth review) - at level 1 a key in no list is a name: its whole
/// value is hashed, at any depth; a listed clear key stays; a credential is dropped; at level 0
/// nothing changes.
#[test]
fn dsc_918_an_unknown_key_is_hashed_at_level_1() {
    let original = json!({
        "note": "marker-note",
        "extra": {"inner": "marker-inner", "list": ["marker-list"]},
        "network": "marker-net",
        "mac": "aa:bb:cc:00:00:01",
        "cidr": "192.0.2.0/24",
        "adapters": [{"mac": "aa:bb:cc:00:00:02", "who": "marker-who"}],
        "wifiPass": "pw",
        "vlan": 20,
    });
    let mut open = original.as_object().unwrap().clone();
    hide(&mut open, "unifi:home", "aa:bb:cc:00:00:01", 0);
    assert_eq!(Value::Object(open), original, "level 0 changes nothing");
    let mut m = original.as_object().unwrap().clone();
    hide(&mut m, "unifi:home", "aa:bb:cc:00:00:01", 1);
    let text = Value::Object(m.clone()).to_string();
    assert!(!text.contains("marker"), "{text}");
    assert!(m.get("wifiPass").is_none(), "a credential is dropped");
    assert_eq!(m["mac"], "aa:bb:cc:00:00:01");
    assert_eq!(m["cidr"], "192.0.2.0/24");
    assert_eq!(m["vlan"], 20);
    assert_eq!(
        m["adapters"][0]["mac"], "aa:bb:cc:00:00:02",
        "a clear key is searched inside"
    );
    assert_eq!(
        m["network"],
        crate::cmdb::view::shown("marker-net", 1).as_str()
    );
    assert_eq!(
        m["extra"]["list"][0],
        crate::cmdb::view::shown("marker-list", 1).as_str()
    );
}
