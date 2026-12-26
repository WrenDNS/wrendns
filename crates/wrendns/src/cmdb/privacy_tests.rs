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
    NetRow, NodeRow, WorkloadRow, batch_from_observations, batch_from_observations_with_topology,
    from_cluster, from_config, from_dhcp_leases, from_lease_view, from_networks, from_queries,
    from_workloads,
};
use crate::cmdb::feed::{Ctx, Feed, Producer};
use crate::cmdb::model::{Record, SourceBatch, SourceId, kind_of};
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

/// The SNMP poller's observations and topology facts of the walk fixtures (switch, stack, gateway).
fn snmp_observations() -> (Vec<InvObs>, Vec<crate::discovery::topology::TopologyFacts>) {
    use crate::discovery::snmp_fixtures::{Clock, FakeMib, GATEWAY, STACKED_SWITCH, SWITCH};
    use crate::discovery::snmp_job::{AuthSpec, Secret, SnmpRequest};
    use crate::discovery::snmp_tables::{Context, InfraSet, Mac, interpret};
    let subnets: Vec<crate::discovery::sources::Ipv4Subnet> = ["10.0.10.0/24", "192.168.20.0/24"]
        .iter()
        .filter_map(|s| crate::discovery::sources::Ipv4Subnet::parse(s))
        .collect();
    let infra = InfraSet::default();
    let wifi: std::collections::HashSet<Mac> = std::collections::HashSet::new();
    let mut out = Vec::new();
    let mut topos = Vec::new();
    for (agent, walk) in [
        ("core-switch", SWITCH),
        ("stack-switch", STACKED_SWITCH),
        ("gateway", GATEWAY),
    ] {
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
            collect_topology: true,
            wifi_macs: &wifi,
        };
        let interpreted = interpret(&rows, &cx);
        out.extend(interpreted.observations);
        if let Some(t) = interpreted.topology {
            topos.push(t);
        }
    }
    (out, topos)
}

/// UniFi's three reads with topology enabled: its own devices (with ports, LLDP, serial, BSSIDs),
/// the clients' fields (wired port, AP, AP MAC, SSID, band, VLAN, network) and the history.
fn unifi_observations() -> (
    Vec<InvObs>,
    Option<crate::discovery::topology::TopologyFacts>,
    Vec<InvObs>,
    Vec<InvObs>,
) {
    use crate::discovery::reads::{all_users, client_fields_with_topology, devices_with_topology};
    let answer = json!({ "data": [
        {
            "_id": "64ab", "mac": "aa:bb:cc:00:00:01", "ip": "192.168.1.2", "name": "office-switch",
            "type": "usw", "serial": "SN-12345678", "model": "USW-24", "version": "7.1.2",
            "ethernet_table": [ { "mac": "aa:bb:cc:00:00:11" } ],
            "uplink": { "port_idx": 24 },
            "lldp_table": [ { "chassis_id": "aa:bb:cc:00:00:09", "chassis_name": "gateway", "port_id": "eth3", "port_descr": "uplink-desc", "local_port_idx": 24 } ],
            "port_table": [
                { "port_idx": 3, "ifname": "eth2", "name": "Desk", "up": true, "speed": 1000, "mac": "aa:bb:cc:00:00:13", "mac_table": [ { "mac": "02:00:00:00:00:01", "vlan": 20, "age": 30 } ] },
                { "port_idx": 1, "is_wan": true, "up": true, "speed": 2500 },
            ],
        },
        {
            "mac": "aa:bb:cc:00:00:02", "ip": "192.168.1.3", "name": "lounge-ap", "type": "uap",
            "vap_table": [ { "bssid": "aa:bb:cc:00:00:22" } ],
        },
    ]});
    let empty_infra = std::collections::HashSet::new();
    let empty_wifi = std::collections::HashSet::new();
    let dev = devices_with_topology(&answer, "udm", NOW, true, &empty_infra, &empty_wifi);
    let sta = json!({ "data": [
        { "mac": "02:00:00:00:00:01", "is_wired": true, "sw_mac": "aa:bb:cc:00:00:01", "sw_port": 4, "vlan": 20, "network": "IoT" },
        { "mac": "02:00:00:00:00:02", "is_wired": false, "ap_mac": "aa:bb:cc:00:00:02", "essid": "HomeWiFi", "radio": "na", "network": "Default" },
    ]});
    let users = json!({ "data": [
        { "mac": "02:00:00:00:00:02", "first_seen": 1234, "last_ip": "192.168.1.40", "last_seen": NOW, "name": "tablet" },
    ]});
    let fields = client_fields_with_topology(&sta, Some(&users), &dev.device_names, NOW, true);
    let history = all_users(&users, "udm", NOW, 720);
    (
        dev.observations,
        dev.topology,
        fields.observations,
        history.observations,
    )
}

/// An inventory observation with every field the adapter reads set, for the fields no parser
/// sets today (a hint's host name and transient topology hints).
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
        serials: Vec::new(),
        stack_id: Some("STK-TEST-01".into()),
        device_key: Some("k".into()),
        model: Some("m".into()),
        role: Some("r".into()),
        firmware: Some("f".into()),
        hostname: Some("h".into()),
        port_ref: Some(("k".into(), "port1".into())),
        ap_mac: Some("aa:bb:cc:00:00:02".into()),
        ssid: Some("HomeWiFi".into()),
        band: Some("5ghz".into()),
        arp_owner: Some("gw".into()),
        arp_if_index: Some(1),
    }));
    o
}

/// The records of every source: SNMP, UniFi (devices, fields, history), Home Assistant, the
/// routers' DHCP leases (UniFi and OPNsense), mDNS, the configuration (clients, subnets,
/// upstreams, listeners), the cluster's members, the routers' and this node's networks, the
/// queries and the workloads.
fn every_batch() -> Vec<SourceBatch> {
    let mut out = Vec::new();
    let (snmp_obs, snmp_topos) = snmp_observations();
    let mut merged_snmp = crate::discovery::topology::TopologyFacts::default();
    for t in snmp_topos {
        merged_snmp.devices.extend(t.devices);
        merged_snmp.ports.extend(t.ports);
    }
    out.push(batch_from_observations_with_topology(
        &snmp_obs,
        Some(&merged_snmp),
        SourceId::named("snmp", "core"),
        AT,
    ));
    let (dev, dev_topo, fields, history) = unifi_observations();
    out.push(batch_from_observations_with_topology(
        &dev,
        dev_topo.as_ref(),
        SourceId::test("unifi:udm#devices"),
        AT,
    ));
    out.push(batch_from_observations(
        &fields,
        SourceId::test("unifi:udm#fields"),
        AT,
    ));
    out.push(batch_from_observations(
        &history,
        SourceId::test("unifi:udm#history"),
        AT,
    ));
    out.push(batch_from_observations(
        &[every_field()],
        SourceId::test("unifi:udm"),
        AT,
    ));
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
    out.push(batch_from_observations(
        &ha,
        SourceId::test("home_assistant:ha"),
        AT,
    ));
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
    let mut dhcp = crate::devices::Leases::new();
    let dip = Ipv4Addr::new(192, 168, 1, 63);
    dhcp.insert(
        dip,
        crate::devices::Lease {
            mac: "aa:bb:cc:00:00:63".into(),
            ip: dip,
            hostname: Some("dhcp-laptop".into()),
            expires: 0,
            router: Some("dns1".into()),
            offline: false,
            ipv6: Vec::new(),
        },
    );
    out.extend(from_dhcp_leases(&dhcp, "dns1", AT));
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
    out.push(batch_from_observations(&m, SourceId::fixed("mdns"), AT));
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
                source: SourceId::test("unifi:udm#networks"),
                name: "IoT".into(),
                cidr: "192.168.20.0/24".into(),
                vlan: Some(20),
                gateway: Some("192.168.20.1".into()),
                domain: Some("home.example".into()),
                purpose: Some("corporate".into()),
            },
            NetRow {
                source: SourceId::fixed("cluster"),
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

/// REQ: DSC-918 (T31.9b fourth and fifth reviews) - the lists: each key in one list only (in no
/// case spelt as a clear key and a name at once), matched in exact case, and no listed key is a
/// credential at the top of a record.
#[test]
fn dsc_918_the_lists_are_disjoint_and_hold_no_credential() {
    let mut seen = BTreeSet::new();
    for k in NAME_ATTRS.iter().chain(CLEAR_ATTRS) {
        assert!(seen.insert(*k), "{k} is listed twice");
        assert!(!is_secret_key(k, true), "{k} is listed but is a credential");
    }
    let names: BTreeSet<String> = NAME_ATTRS.iter().map(|k| k.to_ascii_lowercase()).collect();
    for k in CLEAR_ATTRS {
        assert!(
            !names.contains(&k.to_ascii_lowercase()),
            "{k} is a name in another case"
        );
        // A spelling of a clear key in another case is in no list: a name, or a credential.
        let upper = k.to_ascii_uppercase();
        if upper != *k {
            assert_ne!(class(&upper, true), AttrClass::Clear, "{upper}");
        }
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
        key_gen: 0,
    };
    let mut observed = 0usize;
    for (origin, r) in batches
        .iter()
        .flat_map(|b| b.records.iter().map(move |r| (&b.origin, r)))
    {
        if let Ok(o) = p.observation(r, origin, AT * 1000, &ctx) {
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

/// The code of the cmdb module (every file but the tests), by file name.
const MODULE: &[(&str, &str)] = &[
    ("adapters.rs", include_str!("adapters.rs")),
    ("apply.rs", include_str!("apply.rs")),
    ("compact.rs", include_str!("compact.rs")),
    ("device_ids.rs", include_str!("device_ids.rs")),
    ("engine.rs", include_str!("engine.rs")),
    ("export.rs", include_str!("export.rs")),
    ("feed.rs", include_str!("feed.rs")),
    ("inbox.rs", include_str!("inbox.rs")),
    ("manual.rs", include_str!("manual.rs")),
    ("mod.rs", include_str!("mod.rs")),
    ("model.rs", include_str!("model.rs")),
    ("privacy.rs", include_str!("privacy.rs")),
    ("replication.rs", include_str!("replication.rs")),
    ("resolve.rs", include_str!("resolve.rs")),
    ("runtime.rs", include_str!("runtime.rs")),
    ("thread.rs", include_str!("thread.rs")),
    ("view.rs", include_str!("view.rs")),
];

/// A file's code without its tests (from the first `#[cfg(test)]` at the start of a line).
fn code_of(src: &str) -> &str {
    src.find("\n#[cfg(test)]").map_or(src, |i| &src[..i])
}

/// The attribute names the cmdb module writes as literals, outside its tests: the arguments of
/// `Record`'s setters (`.text("x"`, `.list(`, `.num(`, `.opt_text(`) and of a direct write to an
/// attribute map (`attrs.insert(`, `attrs.entry(`), with the file each is in.
fn attribute_literals() -> BTreeSet<(String, &'static str)> {
    let mut out = BTreeSet::new();
    for (file, src) in MODULE {
        for k in literals_in(code_of(src)) {
            out.insert((k, *file));
        }
    }
    out
}

/// The literals one piece of code passes as an attribute name.
fn literals_in(code: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for call in [
        ".text(",
        ".list(",
        ".num(",
        ".bool_val(",
        ".val(",
        ".opt_text(",
        "attrs.insert(",
        "attrs.entry(",
    ] {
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

/// The record-producing functions of `adapters.rs` the fixtures of [`every_batch`] reach (each is
/// called there, or by one called there: `records_from_observations` by
/// `batch_from_observations` and `from_lease_view`). `router_kinds` makes no record.
const FIXTURE_ADAPTERS: &[&str] = &[
    "records_from_observations",
    "from_lease_view",
    "from_dhcp_leases",
    "batch_from_observations",
    "batch_from_observations_with_topology",
    "from_config",
    "from_cluster",
    "from_networks",
    "from_queries",
    "from_workloads",
    "router_kinds",
];

/// REQ: DSC-918 (T31.9b fourth and fifth reviews) - a scan of the cmdb module's code: every
/// attribute name it writes as a literal, through `Record`'s setters or straight into an attribute
/// map, in `adapters.rs` or any other file, is listed, so a new one cannot be added unseen even
/// before a fixture reaches it; and every function of `adapters.rs` is one the fixture test reaches
/// ([`FIXTURE_ADAPTERS`]), so a new adapter fails here until a fixture covers it.
#[test]
fn dsc_918_every_attribute_literal_is_classified() {
    let found = attribute_literals();
    let lits: BTreeSet<String> = found.iter().map(|(k, _)| k.clone()).collect();
    assert!(lits.len() >= 30, "the scan finds the literals: {lits:?}");
    let unlisted: Vec<&(String, &str)> =
        found.iter().filter(|(k, _)| listed(k).is_none()).collect();
    assert!(
        unlisted.is_empty(),
        "literals in no list (add each to NAME_ATTRS or CLEAR_ATTRS): {unlisted:?}"
    );
    // The scan sees a direct write to an attribute map, on one line or two.
    let probe = "x.attrs.insert(\"probe_a\", v); y.attrs.entry(\n \"probe_b\").or_default();";
    assert_eq!(
        literals_in(probe),
        ["probe_a".to_owned(), "probe_b".to_owned()]
            .into_iter()
            .collect()
    );
    // Every file of the module is scanned (a new file must be added to MODULE).
    let files: BTreeSet<&str> = MODULE.iter().map(|(f, _)| *f).collect();
    for f in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src/cmdb"))
        .unwrap()
        .filter_map(Result::ok)
    {
        let path = f.path();
        let name = f.file_name().to_string_lossy().into_owned();
        if path.extension().is_some_and(|e| e == "rs") && !name.contains("tests") {
            assert!(files.contains(name.as_str()), "{name} is not scanned");
        }
    }
    // Every function of `adapters.rs` is reached by the fixtures.
    let code = code_of(include_str!("adapters.rs"));
    let fns: BTreeSet<&str> = code
        .match_indices("fn ")
        .filter_map(|(at, _)| {
            let rest = &code[at + 3..];
            let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))?;
            Some(&rest[..end])
        })
        .filter(|f| code.contains(&format!("pub(crate) fn {f}")))
        .collect();
    let covered: BTreeSet<&str> = FIXTURE_ADAPTERS.iter().copied().collect();
    assert_eq!(
        fns, covered,
        "an adapter the fixture test does not reach: add a fixture to every_batch and list it"
    );
    for k in [
        "network",
        "member_of",
        "domain",
        "vlan_id",
        "attached_owner",
    ] {
        assert!(lits.contains(k), "the scan finds {k}: {lits:?}");
    }
    for k in [
        wrendns_observation::record::ATTR_SERIAL_REFUSED,
        wrendns_observation::record::ATTR_APP_VERSION,
        wrendns_observation::record::RAW_TRUNCATED,
    ] {
        assert_eq!(listed(k), Some(AttrClass::Clear), "{k}");
    }
}

/// The router `home`'s source, as an adapter gives it.
fn home() -> SourceId {
    SourceId::named("unifi", "home")
}

/// REQ: DSC-906, DSC-918 (T31.9b fourth and sixth reviews) - at level 1 a key in no list is a
/// name: its whole value is hashed, at any depth, and the key itself is hashed too, at the top of
/// a record as below it (a key built at run time could hold a name); a listed clear key stays; a
/// credential is dropped; at level 0 nothing changes.
#[test]
fn dsc_918_an_unknown_key_is_hashed_at_level_1() {
    // REQ: DSC-918 (T31.9b ninth review) - names hashed now are compared with labels
    // made later: the process-wide key must not change between.
    let _key = crate::privacy::test_key_lock();
    let original = json!({
        "note": "marker-note",
        "marker-topnum": 3,
        "extra": {"inner": "marker-inner", "list": ["marker-list"]},
        "network": "marker-net",
        "mac": "aa:bb:cc:00:00:01",
        "cidr": "192.0.2.0/24",
        "adapters": [{"mac": "aa:bb:cc:00:00:02", "who": "marker-who"}],
        "wifiPass": "pw",
        "vlan": 20,
    });
    let mut open = original.as_object().unwrap().clone();
    hide(&mut open, &home(), "aa:bb:cc:00:00:01", 0);
    assert_eq!(Value::Object(open), original, "level 0 changes nothing");
    let mut m = original.as_object().unwrap().clone();
    hide(&mut m, &home(), "aa:bb:cc:00:00:01", 1);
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
    // A top-level key in no list is hashed itself (sixth review), its value too.
    let shown = |s: &str| crate::cmdb::view::shown(s, 1);
    assert!(
        m.get("note").is_none() && m.get("extra").is_none(),
        "{text}"
    );
    assert_eq!(m[shown("note").as_str()], shown("marker-note").as_str());
    assert_eq!(m[shown("marker-topnum").as_str()], 3);
    // The keys of a name's map are hashed too (fifth review).
    assert_eq!(
        m[shown("extra").as_str()][shown("list").as_str()][0],
        shown("marker-list").as_str()
    );
}

/// REQ: DSC-906, DSC-918 (T31.9b fifth review) - a key that differs only in case from a key with a
/// record rule (`Key`, `KEY`, `Address`, `Device_Key`) is in no list: it is hashed or dropped as a
/// credential, never passed clear, in the view's attributes and in the feed's `attrs` and raw
/// record; the adapters' own spellings keep their rules.
#[test]
fn dsc_918_a_key_in_another_case_never_passes_clear() {
    // REQ: DSC-918 (T31.9b ninth review) - names hashed now are compared with labels
    // made later: the process-wide key must not change between.
    let _key = crate::privacy::test_key_lock();
    let original = json!({
        "Key": "client:marker-Key-upper",
        "KEY": "upstream:marker-KEY",
        "Address": "https://marker-Address.example/",
        "Device_Key": "unifi:home|marker-dk",
        "Addresses": ["marker-addrs.local"],
        "Vlan": "marker-vlan",
        "Network": "marker-net",
        "key": "ip:192.0.2.1",
        "device_key": "unifi:home|dk-1",
    });
    for k in ["Key", "KEY", "Address", "Device_Key", "Addresses", "Vlan"] {
        assert_ne!(class(k, true), AttrClass::Clear, "{k}");
    }
    let mut m = original.as_object().unwrap().clone();
    hide(&mut m, &home(), "aa:bb:cc:00:00:01", 1);
    let text = Value::Object(m.clone()).to_string();
    assert!(!text.contains("marker"), "{text}");
    assert_eq!(
        m["key"], "ip:192.0.2.1",
        "the adapters' spelling keeps its rule"
    );
    assert_eq!(
        m["device_key"],
        scoped_value(&home(), "unifi:home|dk-1", 1).as_str()
    );
    // Through the feed: the record's attributes and its raw record.
    let feed = Arc::new(Feed::default());
    feed.start("node-a", 2, 1);
    let p = Producer::new(Arc::clone(&feed), "cluster-1", "node-a");
    let nowhere = |_: std::net::IpAddr| -> Option<String> { None };
    let ctx = Ctx {
        level: 1,
        locate: &nowhere,
        key_gen: 0,
    };
    let mut r = Record::new(
        "unifi:home",
        "aa:bb:cc:00:00:01",
        crate::cmdb::model::RecKind::Device,
        AT,
    );
    r.text("mac", "aa:bb:cc:00:00:01");
    for (k, v) in original.as_object().unwrap() {
        r.attrs.insert(k.clone(), v.clone());
    }
    let o = p.observation(&r, &home(), AT * 1000, &ctx).unwrap();
    let text = serde_json::to_string(&o).unwrap();
    assert!(!text.contains("marker"), "{text}");
}

/// REQ: DSC-906, DSC-918 (T31.9b fifth and sixth reviews) - at level 1 the keys of a map are
/// hashed like its values, inside a name and inside a key in no list, at any depth (a map keyed by
/// a user, a group or a host name); a listed key inside stays as written. Inside a clear key's
/// object a key in no list (one that holds no credential word) is hashed with its value.
#[test]
fn dsc_918_the_keys_of_a_map_are_hashed_at_level_1() {
    // REQ: DSC-918 (T31.9b ninth review) - names hashed now are compared with labels
    // made later: the process-wide key must not change between.
    let _key = crate::privacy::test_key_lock();
    let original = json!({
        "per_user": {"marker-anna": 3, "inner": {"marker-bob": "x"}, "mac": "aa:bb:cc:00:00:07"},
        "member_of": [{"marker-group": true}],
        "adapters": [{"marker-in-clear": "v", "mac": "aa:bb:cc:00:00:02"}],
    });
    let mut m = original.as_object().unwrap().clone();
    hide(&mut m, &home(), "aa:bb:cc:00:00:01", 1);
    let text = Value::Object(m.clone()).to_string();
    assert!(!text.contains("marker"), "{text}");
    let shown = |s: &str| crate::cmdb::view::shown(s, 1);
    let per_user = shown("per_user");
    assert_eq!(
        m[per_user.as_str()][shown("marker-anna").as_str()],
        3,
        "{text}"
    );
    assert_eq!(
        m[per_user.as_str()]["mac"],
        shown("aa:bb:cc:00:00:07").as_str(),
        "a listed key in a name keeps its key, its value is the name's"
    );
    assert_eq!(m["adapters"][0]["mac"], "aa:bb:cc:00:00:02");
    assert_eq!(
        m["adapters"][0][shown("marker-in-clear").as_str()],
        shown("v").as_str(),
        "a key in no list inside a clear key's object is hashed with its value: {text}"
    );
    let mut open = original.as_object().unwrap().clone();
    hide(&mut open, &home(), "aa:bb:cc:00:00:01", 0);
    assert_eq!(Value::Object(open), original, "level 0 changes nothing");
}

/// REQ: DSC-906, DSC-918 (T31.9b fifth and sixth reviews) - a clear key holds only what its class
/// allows at level 1, at any depth: an `addresses` or `gateway` string that is not an IP address,
/// an `address` that is neither an IP address nor one and a port, and a `cidr` that is not an IP
/// network are hashed, inside lists and nested lists too; a `vlan` or `vlan_id` that is not a
/// number is hashed; a `device_key`, `owner` or `attached_owner` not scoped by the record's own
/// source is hashed whole, and so are the feed's `parent` and stable key built from them.
#[test]
fn dsc_918_a_clear_key_holds_only_what_its_class_allows() {
    // REQ: DSC-918 (T31.9b ninth review) - labels computed now are compared with output made
    // later: the process-wide key must not change between.
    let _key = crate::privacy::test_key_lock();
    let original = json!({
        "addresses": ["192.0.2.77", "marker-addr.local", "2001:db8::1",
                      {"address": "marker-pi.home.example:8443", "prefixLength": 24},
                      ["marker-nested-addr", "192.0.2.78"]],
        "address": "marker-pi.home.example:8443",
        "vlan": "marker-vlan",
        "vlan_id": 20,
        "gateway": "marker-gateway.local",
        "cidr": ["marker-cidr", "192.0.2.0/24"],
        "nested": {"vlan": "marker-inner-vlan", "address": ["marker-addr-list.local", "192.0.2.9"]},
        "device_key": "marker-devkey-text",
        "owner": "marker-owner-text",
        "attached_owner": "marker-att-text",
    });
    let cluster = SourceId::fixed("cluster");
    let mut m = original.as_object().unwrap().clone();
    hide(&mut m, &cluster, "node:0a1b2c3d4e5f6071", 1);
    let text = Value::Object(m.clone()).to_string();
    assert!(!text.contains("marker"), "{text}");
    assert_eq!(m["addresses"][0], "192.0.2.77");
    assert_eq!(m["addresses"][2], "2001:db8::1");
    assert_eq!(m["addresses"][3]["prefixLength"], 24);
    assert_eq!(m["addresses"][4][1], "192.0.2.78");
    assert_eq!(m["cidr"][1], "192.0.2.0/24");
    assert_eq!(m["vlan_id"], 20);
    for clear in ["192.0.2.53", "192.0.2.53:8443", "[2001:db8::1]:443"] {
        let mut a = json!({ "address": [clear], "gateway": "192.0.2.1", "cidr": "2001:db8::/32" })
            .as_object()
            .unwrap()
            .clone();
        hide(&mut a, &cluster, "node:0a1b2c3d4e5f6071", 1);
        assert_eq!(a["address"][0], clear, "an address stays");
        assert_eq!(a["gateway"], "192.0.2.1");
        assert_eq!(a["cidr"], "2001:db8::/32");
    }
    let mut open = original.as_object().unwrap().clone();
    hide(&mut open, &cluster, "node:0a1b2c3d4e5f6071", 0);
    assert_eq!(Value::Object(open), original, "level 0 changes nothing");
    // REQ: DSC-918 (T31.9b seventh review) - a `mac` must be a MAC, at any depth; a record key
    // is kept only in a shape the node builds from typed values, and a network's key keeps its
    // `net:` part only when that is a CIDR.
    let mut macs = json!({"mac": "marker-mac-text", "raw": {"mac": ["marker-mac-list", ["marker-mac-nested"]]}})
        .as_object()
        .unwrap()
        .clone();
    hide(&mut macs, &cluster, "node:0a1b2c3d4e5f6071", 1);
    let text = Value::Object(macs).to_string();
    assert!(!text.contains("marker"), "{text}");
    let mut mac = json!({"mac": "aa:bb:cc:00:00:01"})
        .as_object()
        .unwrap()
        .clone();
    hide(&mut mac, &cluster, "node:0a1b2c3d4e5f6071", 1);
    assert_eq!(mac["mac"], "aa:bb:cc:00:00:01", "a MAC stays");
    let config = SourceId::fixed("config");
    for k in [
        "marker",
        "ip:marker",
        "subnet:marker",
        "network:marker|0",
        "net:marker|x",
    ] {
        let shown = crate::cmdb::view::shown_key(&config, k, 1);
        assert!(!shown.contains("marker"), "{k}: {shown}");
        assert_eq!(crate::cmdb::view::shown_key(&config, k, 0), k);
    }
    for k in [
        "aa:bb:cc:00:00:01",
        "192.0.2.7",
        "ip:192.0.2.7",
        "subnet:192.0.2.0/24",
        "network:192.0.2.0/24|20",
        "service:0123456789abcdef|Udp:0.0.0.0:53",
        "service:0123456789abcdef|api:[::]:8443",
    ] {
        assert_eq!(crate::cmdb::view::shown_key(&config, k, 1), k, "{k} stays");
    }
    // REQ: DSC-918 (T31.9b eighth and ninth reviews; owner decision 2026-12-01) - `node:` and
    // `service:` keep only a typed value: a node ID exactly in the cluster's form (16 lowercase hex
    // digits) from the `cluster` source, a listener in the adapter's form from the `config` source.
    // The node's configured name in them is hashed by the one rule (`node_label`), the same label
    // in the node record's key, a listener's key and its `node` attribute, so a listener still
    // joins its node. Any other text after them, or the same key from another source, is hashed
    // whole.
    assert_eq!(
        crate::cmdb::view::shown_key(&cluster, "node:0123456789abcdef", 1),
        "node:0123456789abcdef",
        "a member's ID stays"
    );
    let named = crate::cmdb::view::shown("zqmark-pi", 1);
    assert_eq!(node_label("zqmark-pi", 1), named);
    assert_eq!(node_label("zqmark-pi", 0), "zqmark-pi", "level 0 keeps it");
    assert_eq!(
        crate::cmdb::view::shown_key(&cluster, "node:zqmark-pi", 1),
        format!("node:{named}"),
        "a standalone node's record"
    );
    for (k, want) in [
        (
            "service:zqmark-pi|Udp:0.0.0.0:53",
            format!("service:{named}|Udp:0.0.0.0:53"),
        ),
        (
            "service:zqmark-pi|api:[::]:8443",
            format!("service:{named}|api:[::]:8443"),
        ),
    ] {
        assert_eq!(crate::cmdb::view::shown_key(&config, k, 1), want);
    }
    let mut attrs = json!({"node": "zqmark-pi", "key": "service:zqmark-pi|Udp:0.0.0.0:53"})
        .as_object()
        .unwrap()
        .clone();
    hide(&mut attrs, &config, "service:zqmark-pi|Udp:0.0.0.0:53", 1);
    assert_eq!(
        attrs["node"],
        named.as_str(),
        "the node attribute: the same label"
    );
    let mut member = json!({"node": "0123456789abcdef"})
        .as_object()
        .unwrap()
        .clone();
    hide(
        &mut member,
        &config,
        "service:0123456789abcdef|Udp:0.0.0.0:53",
        1,
    );
    assert_eq!(member["node"], "0123456789abcdef", "a node ID stays");
    // REQ: DSC-918 (T31.9b ninth review) - only exactly the cluster's form is an ID: a short hex
    // word may be a name, and 15 or 17 digits are not the cluster's.
    for id in [
        "cafe",
        "ada",
        "decade",
        "0123456789abcde",
        "0123456789abcdef0",
    ] {
        assert!(!is_node_id(id), "{id}");
        let k = format!("node:{id}");
        assert_eq!(
            crate::cmdb::view::shown_key(&cluster, &k, 1),
            format!("node:{}", crate::cmdb::view::shown(id, 1)),
            "{k} is hashed"
        );
    }
    assert!(is_node_id("0123456789abcdef"));
    let unifi = SourceId {
        kind: "unifi".into(),
        instance: Some("home".into()),
        feed: None,
    };
    let mdns = SourceId::fixed("mdns");
    for (own, k) in [
        (&cluster, "node:zqmark"),
        (&cluster, "node:0123456789ABCDEF"),
        (&config, "node:0123456789abcdef"),
        (&mdns, "node:0123456789abcdef"),
        (&config, "service:zqmark"),
        (&config, "service:zqmark|udp"),
        (&config, "service:n1|zqmark:0.0.0.0:53"),
        (&config, "service:n1|Udp:zqmark"),
        (&config, "service:zqmark host|Udp:0.0.0.0:53"),
        (&cluster, "service:n1|Udp:0.0.0.0:53"),
        (&mdns, "service:n1|Udp:0.0.0.0:53"),
        (&unifi, "service:n1|Udp:0.0.0.0:53"),
    ] {
        let shown = crate::cmdb::view::shown_key(own, k, 1);
        assert_ne!(shown, k, "{k} from {}: hashed", own.key());
        assert!(!shown.contains("zqmark"), "{k}: {shown}");
        assert_eq!(
            crate::cmdb::view::shown_key(own, k, 0),
            k,
            "level 0 keeps it"
        );
    }
    // A top-level `key` that is not text is hashed whole, nested lists too.
    let mut listed = json!({"key": ["zqmark-text", ["zqmark-nested"]], "other": 1})
        .as_object()
        .unwrap()
        .clone();
    hide(&mut listed, &config, "service:n1|Udp:0.0.0.0:53", 1);
    let text = Value::Object(listed.clone()).to_string();
    assert!(!text.contains("zqmark"), "{text}");
    let mut open = json!({"key": ["zqmark-text"]}).as_object().unwrap().clone();
    hide(&mut open, &config, "service:n1|Udp:0.0.0.0:53", 0);
    assert_eq!(open["key"][0], "zqmark-text", "level 0 changes nothing");
    // Through the feed: the parent and the stable key built from plain text are hashed whole.
    let feed = Arc::new(Feed::default());
    feed.start("node-a", 2, 1);
    let p = Producer::new(Arc::clone(&feed), "cluster-1", "node-a");
    let nowhere = |_: std::net::IpAddr| -> Option<String> { None };
    let ctx = Ctx {
        level: 1,
        locate: &nowhere,
        key_gen: 0,
    };
    let mut r = Record::new(
        "unifi:home",
        "aa:bb:cc:00:00:01",
        crate::cmdb::model::RecKind::Device,
        AT,
    );
    r.text("mac", "aa:bb:cc:00:00:01")
        .text("device_key", "marker-devkey-text")
        .text("attached_owner", "marker-att-text")
        .text("attached_port", "port1");
    let o = p.observation(&r, &home(), AT * 1000, &ctx).unwrap();
    let text = serde_json::to_string(&o).unwrap();
    assert!(!text.contains("marker"), "{text}");
    assert_eq!(
        o.parent.as_ref().unwrap().source_record_id,
        crate::cmdb::view::shown("marker-att-text|port1", 1)
    );
}

/// The configured names a test puts in sources: a marker word on both sides of each separator the
/// labels and keys are built with (`#`, `|`, `:`, `/`, the pin's `\x1f`, the feed's `\0`), and of
/// a control, a bidirectional and a format character. The configuration's validation is not relied
/// on: a router's name may be any text (`wrendns-config` checks only that it is unique and not
/// empty).
const ODD_NAMES: &[&str] = &[
    "marker#marker-hash",
    "marker|marker-pipe",
    "marker:marker-colon",
    "marker/marker-slash",
    "marker\u{1f}marker-unit",
    "marker\0marker-nul",
    "marker\nmarker-newline",
    "marker\u{202e}marker-bidi",
    "marker\u{200b}marker-zwsp",
    "marker\u{feff}marker-bom",
    "marker#devices",
    "marker|x#devices|y",
];

/// REQ: DSC-906, DSC-918 (owner decision 2026-12-01; ADR-1118 note (m); T31.9b sixth review) - a
/// configured source's label: its composed key at level 0; at level 1 its instance hashed whole,
/// whatever characters it holds, the same hash for every feed of one router and in every value
/// scoped by it, its kind and feed kept; a source that is not one of several keeps its kind. A
/// value not scoped by the record's own source is hashed whole, never parsed; a record key that is
/// not a source's (a MAC, a node's) is kept. A source the store holds by its composed key is
/// matched whole against the configured ones, and one that matches none has all of its text after
/// the kind hashed.
#[test]
fn dsc_918_a_configured_source_has_one_label() {
    // REQ: DSC-918 (T31.9b seventh review) - labels computed now are compared with output
    // made later: no test may change the process-wide key between.
    let _key = crate::privacy::test_key_lock();
    let shown = |s: &str| crate::cmdb::view::shown(s, 1);
    let h = shown("marker-router");
    let router = SourceId::named("unifi", "marker-router");
    assert_eq!(source_label(&router, 0), "unifi:marker-router");
    assert_eq!(source_label(&router, 1), format!("unifi:{h}"));
    let devices = router.clone().with_feed("devices");
    assert_eq!(source_label(&devices, 1), format!("unifi:{h}#devices"));
    assert_eq!(instance_label(&devices, 1), format!("{h}#devices"));
    for s in ["config", "cluster", "mdns", "neighbor", "queries", "k8s"] {
        assert_eq!(source_label(&SourceId::fixed(s), 1), s);
        assert_eq!(instance_label(&SourceId::fixed(s), 1), s);
    }
    assert_eq!(
        scoped_value(&devices, "unifi:marker-router#devices|64ab", 1),
        format!("unifi:{h}#devices|64ab")
    );
    // A value scoped by another source is hashed whole, never parsed (sixth review).
    assert_eq!(
        scoped_value(&SourceId::fixed("config"), "snmp:marker-router|device|3", 1),
        shown("snmp:marker-router|device|3")
    );
    assert_eq!(
        scoped_key(&SourceId::fixed("config"), "snmp:marker-router|device|3", 1),
        shown("snmp:marker-router|device|3")
    );
    for kept in [
        "service:0a1b2c3d4e5f6071|Udp:0.0.0.0:53",
        "aa:bb:cc:00:00:01",
        "ip:192.0.2.1",
        "config|x",
    ] {
        assert_eq!(scoped_key(&SourceId::fixed("config"), kept, 1), kept);
    }
    // REQ: DSC-918 (T31.9b eighth review) - a member's ID only from the cluster.
    let id = "node:0a1b2c3d4e5f6071";
    assert_eq!(scoped_key(&SourceId::fixed("cluster"), id, 1), id);
    assert_eq!(
        scoped_value(&router, "unifi:marker-router|device", 0),
        "unifi:marker-router|device"
    );
    // Every name, whatever it holds, is hashed whole: in the label, the instance, a scoped value
    // and key, and when the store's composed key is resolved against the configured sources.
    let mut configured = Vec::new();
    for name in ODD_NAMES {
        for kind in ["unifi", "snmp", "import", "home_assistant"] {
            configured.push(SourceId::named(kind, name));
            configured.push(SourceId::named(kind, name).with_feed("devices"));
        }
    }
    let sources = Sources::new(configured.clone());
    for s in &configured {
        let name = s.instance.as_deref().unwrap();
        let label = source_label(s, 1);
        let kind = &s.kind;
        let feed = s
            .feed
            .as_deref()
            .map(|f| format!("#{f}"))
            .unwrap_or_default();
        assert_eq!(label, format!("{kind}:{}{feed}", shown(name)), "{name:?}");
        let key = s.key();
        let values = [
            scoped_value(s, &format!("{key}|dk"), 1),
            scoped_key(s, &format!("{key}|dk|3"), 1),
            instance_label(s, 1),
            sources.subject(&format!("{key}\u{1f}{key}|dk|3"), 1),
            crate::cmdb::view::shown_key(s, &format!("{key}|dk|3"), 1),
        ];
        assert_eq!(values[0], format!("{label}|dk"), "{name:?}");
        assert_eq!(values[1], format!("{label}|dk|3"), "{name:?}");
        for v in &values {
            assert!(!v.contains("marker"), "{name:?}: {v:?}");
        }
        // The store's key resolves to a configured source with the same label (two configured
        // sources can share one composed key, `unifi:marker#devices`: either is hashed whole).
        let back = sources.resolve(&key);
        assert_eq!(back.key(), key);
        assert!(!source_label(&back, 1).contains("marker"), "{name:?}");
    }
    // Not configured (a router since removed): everything after the kind is hashed whole.
    let none = Sources::default();
    for name in ODD_NAMES {
        let stored = format!("unifi:{name}#devices");
        let s = none.resolve(&stored);
        assert_eq!(s.key(), stored);
        assert_eq!(
            source_label(&s, 1),
            format!("unifi:{}", shown(&format!("{name}#devices")))
        );
        assert_eq!(
            none.subject(&format!("{stored}\u{1f}{stored}|dk|3"), 1),
            shown(&format!("{stored}\u{1f}{stored}|dk|3"))
        );
    }
    assert_eq!(
        none.subject("config\u{1f}client:marker-laptop", 1),
        format!("config/client:{}", shown("marker-laptop"))
    );
    assert_eq!(none.subject("aa:bb:cc:00:00:01", 1), "aa:bb:cc:00:00:01");
    assert_eq!(
        none.subject("config\u{1f}client:marker-laptop", 0),
        "config/client:marker-laptop"
    );
}

/// REQ: DSC-918 (T31.9b seventh review) - a pin's subject whose source is longer than a configured
/// source it starts with (the rest of the name holds the separator) is hashed whole at level 1, not
/// split at the separator; a subject of the configured source itself still shows its label.
#[test]
fn dsc_918_a_pin_subject_under_a_prefix_source_is_hashed_whole() {
    let _key = crate::privacy::test_key_lock();
    let sources = super::Sources::new(vec![SourceId::named("snmp", "marker-l")]);
    for a in [
        "snmp:marker-l\x1fmarker-r\x1f3c:22:fb:01:00:01",
        "snmp:marker-l\x1fmarker|a|b\x1f3c:22:fb:01:00:01",
    ] {
        let s = sources.subject(a, 1);
        assert!(!s.contains("marker"), "{s}");
        assert_eq!(s, crate::cmdb::view::shown(a, 1));
    }
    let ok = sources.subject("snmp:marker-l\x1f3c:22:fb:01:00:01", 1);
    assert!(
        !ok.contains("marker") && ok.ends_with("/3c:22:fb:01:00:01"),
        "{ok}"
    );
}

/// REQ: DSC-918, OPS-008, ADR-102 (T51.5 AC2, AC3) — own DHCPv4 leases enter the CMDB observation
/// feed as `dhcp:<node>` with class 1 address precedence and router-alias name rank; level 1
/// hashes lease host names and human node names (keeping 16-hex cluster node IDs clear), and
/// level 2+ emits nothing.
#[test]
fn dsc_918_ops_008_dhcp_feed_source_privacy_levels() {
    let _key = crate::privacy::test_key_lock();
    assert_eq!(crate::cmdb::model::class_of("dhcp:node-a"), 1);
    assert_eq!(crate::cmdb::model::name_rank("dhcp:node-a"), 4);

    let mut leases = crate::devices::Leases::new();
    let ip = Ipv4Addr::new(192, 0, 2, 111);
    leases.insert(
        ip,
        crate::devices::Lease {
            mac: "aa:bb:cc:00:00:6f".into(),
            ip,
            hostname: Some("printer-study".into()),
            expires: 0,
            router: Some("pi-primary".into()),
            offline: false,
            ipv6: Vec::new(),
        },
    );
    let batches = from_dhcp_leases(&leases, "pi-primary", AT);
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].source, "dhcp:pi-primary");
    assert_eq!(batches[0].origin, SourceId::named("dhcp", "pi-primary"));
    assert_eq!(batches[0].records.len(), 1);

    // Level 0: clear source label and clear hostname.
    let s0 = source_label(&batches[0].origin, 0);
    assert_eq!(s0, "dhcp:pi-primary");
    let rec = &batches[0].records[0];
    let mut a0: Map<String, Value> = rec
        .attrs
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    hide(&mut a0, &batches[0].origin, &rec.key, 0);
    let p0 = Value::Object(a0).to_string();
    assert!(p0.contains("printer-study"), "{p0}");

    // Level 1: human node name and lease hostname hashed; 16-hex cluster node ID kept clear.
    let s1 = source_label(&batches[0].origin, 1);
    assert!(s1.starts_with("dhcp:h"), "{s1}");
    assert!(!s1.contains("pi-primary"), "{s1}");
    let hex_id = SourceId::named("dhcp", "0123456789abcdef");
    assert_eq!(source_label(&hex_id, 1), "dhcp:0123456789abcdef");
    let mut a1: Map<String, Value> = rec
        .attrs
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    hide(&mut a1, &batches[0].origin, &rec.key, 1);
    let p1_text = Value::Object(a1).to_string();
    assert!(!p1_text.contains("printer-study"), "{p1_text}");
    assert!(
        p1_text.contains(&crate::cmdb::view::shown("printer-study", 1)),
        "{p1_text}"
    );
    assert!(
        p1_text.contains("192.0.2.111"),
        "address stays clear at level 1: {p1_text}"
    );
}

/// REQ: DSC-918 (T38.10, design section 2.5) — every topology validator keeps only exact
/// legal shapes clear at level 1 and hashes malformed values (plus drops nested secrets).
#[test]
fn dsc_918_topology_validators_hash_bad_shapes() {
    let _key = crate::privacy::test_key_lock();
    let snmp = SourceId::named("snmp", "sw1");
    assert!(is_port_id("if1"));
    assert!(is_port_id("if4294967295"));
    assert!(is_port_id("port12"));
    for bad in [
        "",
        "if",
        "port",
        "if01a",
        "if4294967296",
        "Gi1/0/1",
        "port 3",
        "CANARY-PORT",
        "3",
    ] {
        assert!(!is_port_id(bad), "{bad}");
    }
    assert_eq!(
        scoped_port_key(&snmp, "snmp:sw1|sw1|if3", 1),
        format!("snmp:{}|sw1|if3", crate::cmdb::view::shown("sw1", 1))
    );
    let hashed_port = scoped_port_key(&snmp, "snmp:sw1|sw1|CANARY-PORT", 1);
    assert!(!hashed_port.contains("CANARY-PORT"), "{hashed_port}");
    assert_eq!(
        hashed_port,
        format!(
            "snmp:{}|sw1|{}",
            crate::cmdb::view::shown("sw1", 1),
            crate::cmdb::view::shown("CANARY-PORT", 1)
        )
    );

    let mut m = json!({
        "port_id": "CANARY-Gi1/0/3",
        "attached_port": "port3",
        "bssids": ["aa:bb:cc:00:00:01", "CANARY-BSSID"],
        "ap_mac": "CANARY-APMAC",
        "if_index": "CANARY-IF",
        "speed_mbps": "CANARY-SPEED",
        "mac_count": 3,
        "wifi_mac_count": "CANARY-WIFI",
        "vlans": [10, "CANARY-VLAN"],
        "wan": "CANARY-WAN",
        "uplink": true,
        "randomised": "CANARY-RAND",
        "is_infra": "CANARY-INFRA",
        "oper": ["up", "CANARY-OPER"],
        "uplink_reason": ["lldp_infra", "CANARY-REASON"],
        "band": ["5ghz", "CANARY-BAND"],
        "arp_owner": "snmp:sw1|sw1",
        "arp_if_index": "CANARY-ARPIF",
        "remote_port_subtype": "CANARY-SUB",
        "sys_name": "CANARY-SYS",
        "if_name": "CANARY-IFNAME",
        "chassis_name": "CANARY-CHASSIS",
        "alias": "CANARY-ALIAS",
        "ssid": "CANARY-SSID",
        "port_macs": [{
            "mac": "02:00:00:00:00:09",
            "vlans": [20, "CANARY-PVLAN"],
            "randomised": true,
            "is_infra": false,
            "CANARY-EXTRA": "CANARY-VAL",
            "secret_token": "CANARY-SECRET"
        }],
        "neighbours": [{
            "mac": "aa:bb:cc:00:00:02",
            "address": "192.0.2.5",
            "chassis_name": "CANARY-N-CH",
            "sys_name": "CANARY-N-SYS",
            "alias": "CANARY-N-AL",
            "remote_port": "  CANARY-RP  ",
            "remote_port_subtype": 5
        }, {
            "remote_port": "aa:bb:cc:00:00:03"
        }, {
            "remote_port": "192.0.2.9"
        }],
    })
    .as_object()
    .unwrap()
    .clone();
    hide(&mut m, &snmp, "snmp:sw1|sw1|if3", 1);
    let dumped = Value::Object(m.clone()).to_string();
    assert!(!dumped.contains("CANARY"), "{dumped}");
    assert_eq!(m["attached_port"], "port3");
    assert_eq!(m["bssids"][0], "aa:bb:cc:00:00:01");
    assert_eq!(m["mac_count"], 3);
    assert_eq!(m["vlans"][0], 10);
    assert_eq!(m["uplink"], true);
    assert_eq!(m["oper"][0], "up");
    assert_eq!(m["uplink_reason"][0], "lldp_infra");
    assert_eq!(m["band"][0], "5ghz");
    assert_eq!(
        m["arp_owner"],
        format!("snmp:{}|sw1", crate::cmdb::view::shown("sw1", 1)).as_str()
    );
    assert_eq!(
        m["neighbours"][0]["remote_port"],
        crate::cmdb::view::shown("canary-rp", 1).as_str(),
        "non-MAC/IP remote_port is trimmed and lower-cased before hashing"
    );
    assert_eq!(m["neighbours"][1]["remote_port"], "aa:bb:cc:00:00:03");
    assert_eq!(m["neighbours"][2]["remote_port"], "192.0.2.9");
    assert!(m["port_macs"][0].get("secret_token").is_none());
}
