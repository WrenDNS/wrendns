// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-919 (ADR-1242) - what is answered to whom, from a configuration and what the members announce.

use wrendns_config::name_grant::{NameGrant, RecordSet, Service};
use wrendns_proto::{Section, build_query, parse_query, rcode, records, summarize};

use super::*;

const BASE: &str = r#"
[local]
device_domain = "home.example.net"
[api.tls]
self_signed = true
"#;
const HOME: &str = "10.20.0.7";

fn cfg(more: &str) -> Config {
    wrendns_config::Loader::new()
        .toml_str("t.toml", format!("{BASE}{more}"))
        .load()
        .unwrap()
        .config
}

/// `[local]` with more lines.
fn local(lines: &str) -> Config {
    let toml = BASE.replace("[api.tls]", &format!("{lines}\n[api.tls]"));
    wrendns_config::Loader::new()
        .toml_str("t.toml", &toml)
        .load()
        .unwrap()
        .config
}

fn grant(id: &str, findable: bool, ports: &[u16]) -> NameGrant {
    NameGrant {
        id: id.into(),
        name: format!("The {id}"),
        label: id.into(),
        records: Some(RecordSet {
            addresses: vec!["10.20.0.80".parse().unwrap()],
            tcp: Service {
                ports: ports.to_vec(),
                txt: vec!["path=/".into()],
            },
            ttl: 60,
            ..RecordSet::default()
        }),
        mac: None,
        calls_from: None,
        findable,
    }
}

fn node(url: &str, advertise: &str) -> Node {
    Node::of(url, &[advertise.to_owned()], |ip| near(ip, &[])).unwrap()
}

fn two() -> Vec<Node> {
    vec![
        node("https://10.20.0.11", "https://10.20.0.11:8443"),
        node("https://pi-b.example.org", "https://10.20.0.12:8443"),
    ]
}

/// The local data of `cfg` and what is found with it.
fn found(cfg: &Config, nodes: &[Node]) -> (LocalData, Found) {
    let (data, report) = LocalData::from_config(cfg);
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let none = LocalData::default();
    let home = Home {
        local: &data,
        zones: Vec::new(),
        devices: &none,
        published: &[],
    };
    let v6 = vec![("2001:db8:7::1".parse().unwrap(), 64)];
    let f = work_out(cfg, &home, nodes, v6, true);
    (data, f)
}

type Answer = Option<(u16, Vec<(u16, Vec<u8>)>)>;

fn read(len: Option<usize>, out: &[u8]) -> Answer {
    let resp = &out[..len?];
    let all = records(resp).unwrap().map(Result::unwrap);
    Some((
        summarize(resp).unwrap().rcode,
        all.filter(|r| r.section == Section::Answer)
            .map(|r| (r.rtype, r.rdata(resp).to_vec()))
            .collect(),
    ))
}

fn query(name: &str, qtype: u16) -> Vec<u8> {
    let mut b = [0u8; 512];
    let n = NameBuf::from_presentation(name).unwrap();
    let len = build_query(&mut b, 1, &n, qtype, 1, true, None).unwrap();
    b[..len].to_vec()
}

fn ask(f: &Found, name: &str, qtype: u16, from: Option<&str>) -> Answer {
    let q = query(name, qtype);
    let mut out = [0u8; 1500];
    let peer = from.map(|p| p.parse().unwrap());
    let len = f.answer(&parse_query(&q).unwrap(), peer, &mut out, None);
    read(len, &out)
}

fn ask_local(d: &LocalData, name: &str, qtype: u16) -> Answer {
    let q = query(name, qtype);
    let mut out = [0u8; 1500];
    let len = d.answer(&parse_query(&q).unwrap(), &mut out, None);
    read(len, &out)
}

fn wire(name: &str) -> Vec<u8> {
    NameBuf::from_presentation(name).unwrap().as_wire().to_vec()
}

fn srv(port: u16, host: &str) -> (u16, Vec<u8>) {
    let mut v = vec![0, 0, 0, 0];
    v.extend(port.to_be_bytes());
    v.extend(wire(host));
    (rtype::SRV, v)
}

fn doc(f: &Found) -> serde_json::Value {
    serde_json::from_str(f.document.as_ref().unwrap()).unwrap()
}

/// Without a shared name there is an SRV record for each node. One that announces only an address is
/// reached by the companions' name, which has the addresses of all.
#[test]
fn api_919_each_node_is_told_without_a_shared_name() {
    let (_, f) = found(&cfg(""), &two());
    let (_, srvs) = ask(&f, "_wrendns._tcp.home.example.net", rtype::SRV, Some(HOME)).unwrap();
    assert_eq!(srvs.len(), 2);
    assert!(srvs.contains(&srv(443, "companion.home.example.net")));
    assert!(srvs.contains(&srv(443, "pi-b.example.org")));
    let (_, a) = ask(&f, "COMPANION.home.example.net", rtype::A, Some(HOME)).unwrap();
    assert_eq!(
        a,
        [
            (rtype::A, vec![10, 20, 0, 11]),
            (rtype::A, vec![10, 20, 0, 12])
        ]
    );
    let (_, txt) = ask(&f, "_wrendns._tcp.home.example.net", rtype::TXT, Some(HOME)).unwrap();
    assert_eq!(txt, [(rtype::TXT, b"\x03v=1\x0cpath=/api/v1".to_vec())]);
    // Another type of a name that is there: no data, not "no such name".
    let (rc, none) = ask(&f, "companion.home.example.net", rtype::AAAA, Some(HOME)).unwrap();
    assert_eq!((rc, none.len()), (rcode::NOERROR, 0));
    assert_eq!(
        doc(&f)["wrendns"]["url"],
        "https://companion.home.example.net"
    );
}

/// A node with another port isn't reached by the companions' name, which has one port.
#[test]
fn api_919_a_node_with_another_port_needs_a_name() {
    let mut nodes = two();
    nodes.push(node("https://10.20.0.13:8443", "https://10.20.0.13:1"));
    nodes.push(node(
        "https://pi-d.example.org:8443",
        "https://10.20.0.14:1",
    ));
    let (_, f) = found(&cfg(""), &nodes);
    assert_eq!(f.shown.addresses, ["10.20.0.11", "10.20.0.12"]);
    assert_eq!(
        f.shown.targets,
        [
            "companion.home.example.net:443",
            "pi-b.example.org:443",
            "pi-d.example.org:8443"
        ]
    );
}

/// The records follow the shared name, the port and the domain.
#[test]
fn api_919_the_records_follow_the_shared_name_the_port_and_the_domain() {
    let vip = "[[record]]\nname = \"dns.home.example.net\"\ntype = \"A\"\nvalue = \"10.20.0.53\"\n";
    let mut c = local("shared_name = \"DNS.home.example.net\"");
    c.record = cfg(vip).record;
    let (_, f) = found(&c, &[node("https://10.20.0.11", "https://10.20.0.11:1")]);
    let name = "_wrendns._tcp.home.example.net";
    assert_eq!(
        ask(&f, name, rtype::SRV, Some(HOME)).unwrap().1,
        [srv(443, "dns.home.example.net")]
    );
    let companion = "companion.home.example.net";
    let (_, a) = ask(&f, companion, rtype::A, Some(HOME)).unwrap();
    assert_eq!(a, [(rtype::A, vec![10, 20, 0, 53])], "the shared address");
    assert_eq!(doc(&f)["wrendns"]["url"], "https://dns.home.example.net");

    // Another port.
    let (_, f) = found(
        &c,
        &[node("https://10.20.0.11:8443", "https://10.20.0.11:1")],
    );
    assert_eq!(
        ask(&f, name, rtype::SRV, Some(HOME)).unwrap().1,
        [srv(8443, "dns.home.example.net")]
    );
    assert_eq!(
        doc(&f)["wrendns"]["url"],
        "https://dns.home.example.net:8443"
    );

    // A shared name without a record leads nowhere, so it isn't used and the page says so.
    c.record.clear();
    let (_, f) = found(&c, &two());
    assert!(f.shown.shared_name_unknown);
    assert!(!f.shown.targets.iter().any(|t| t.starts_with("dns.")));

    // Another domain: the old names are gone.
    c.local.device_domain = Some("lan.example.org".into());
    let (_, f) = found(&c, &two());
    assert_eq!(ask(&f, name, rtype::SRV, Some(HOME)), None);
    assert!(ask(&f, "_wrendns._tcp.lan.example.org", rtype::SRV, Some(HOME)).is_some());

    // The cluster's shared address is used without a shared name too.
    let c = cfg("[cloud]\nhome_addresses = [\"10.20.0.54\"]\n");
    let (_, f) = found(&c, &two());
    let (_, a) = ask(&f, companion, rtype::A, Some(HOME)).unwrap();
    assert_eq!(a, [(rtype::A, vec![10, 20, 0, 54])]);
}

/// Switched off, without a domain, without HTTPS, or with nothing to call: no answer at all.
#[test]
fn api_919_off_means_no_answer() {
    let mut no_zone = cfg("");
    no_zone.local.device_domain = None;
    let mut no_https = cfg("");
    let off = local("companion_discovery = false");
    no_https.api.tls = None;
    for (c, nodes, state) in [
        (&off, two(), "off"),
        (&no_zone, two(), "no_zone"),
        (&no_https, two(), "no_https"),
        (&cfg(""), Vec::new(), "no_address"),
    ] {
        let (_, f) = found(c, &nodes);
        assert_eq!(f.shown.state, state);
        assert!(f.document.is_none(), "{state}");
        for (n, t) in [
            ("companion.home.example.net", rtype::A),
            ("_wrendns._tcp.home.example.net", rtype::SRV),
            ("_services._dns-sd._udp.home.example.net", rtype::PTR),
        ] {
            assert_eq!(ask(&f, n, t, Some(HOME)), None, "{state} {n}");
        }
    }
    // A member that answers plain HTTP only can't be called by a companion.
    assert_eq!(Node::of("http://10.20.0.11:8053", &[], |_| true), None);
}

/// Only a client at home gets an answer: a private address, the home's own IPv6, or this machine.
#[test]
fn api_919_nobody_outside_the_home_gets_an_answer() {
    let (_, f) = found(&cfg(""), &two());
    let name = "companion.home.example.net";
    for at_home in [
        HOME,
        "192.168.1.9",
        "172.17.0.2",
        "2001:db8:7::99",
        "fd00::9",
        "::ffff:10.20.0.9",
    ] {
        assert!(
            ask(&f, name, rtype::A, Some(at_home)).is_some(),
            "{at_home}"
        );
    }
    for away in [
        Some("198.51.100.7"),
        Some("2001:db8:8::99"),
        Some("100.64.0.9"),
        Some("169.254.1.1"),
        Some("127.0.0.1"),
        Some("::1"),
        None,
    ] {
        for (n, t) in [
            (name, rtype::A),
            ("_wrendns._tcp.home.example.net", rtype::SRV),
            ("_services._dns-sd._udp.home.example.net", rtype::PTR),
        ] {
            assert_eq!(ask(&f, n, t, away), None, "{away:?} {n}");
        }
    }
}

/// An administrator's own record wins, and the page says which. A wildcard is no record of that name.
#[test]
fn api_919_an_own_record_wins_and_a_wildcard_does_not() {
    let own =
        "[[record]]\nname = \"companion.home.example.net\"\ntype = \"A\"\nvalue = \"10.20.0.99\"\n";
    let (d, f) = found(&cfg(own), &two());
    let name = "companion.home.example.net";
    assert_eq!(
        ask(&f, name, rtype::A, Some(HOME)),
        None,
        "left to the record"
    );
    assert_eq!(
        ask_local(&d, name, rtype::A).unwrap().1,
        [(rtype::A, vec![10, 20, 0, 99])]
    );
    assert_eq!(f.shown.own_records, [name]);
    assert!(ask(&f, "_wrendns._tcp.home.example.net", rtype::SRV, Some(HOME)).is_some());

    let own = "[[record]]\nname = \"_wrendns._tcp.home.example.net\"\ntype = \"SRV\"\nvalue = \"0 0 1 x.example.org\"\n";
    let (_, f) = found(&cfg(own), &two());
    let name = "_wrendns._tcp.home.example.net";
    assert_eq!(ask(&f, name, rtype::SRV, Some(HOME)), None);
    assert_eq!(ask(&f, name, rtype::TXT, Some(HOME)), None);
    assert_eq!(f.shown.own_records, [name]);

    let all = "[[record]]\nname = \"*.home.example.net\"\ntype = \"A\"\nvalue = \"10.20.0.99\"\n";
    let c = cfg(all);
    let (d, f) = found(&c, &two());
    assert_eq!(ask_local(&d, "companion.home.example.net", rtype::A), None);
    assert!(f.shown.over_wildcard);
    assert_eq!(ask_local(&d, name, rtype::SRV), None);
    let instance = "wrendns._wrendns._tcp.home.example.net";
    assert_eq!(ask_local(&d, instance, rtype::SRV), None);
    assert!(ask(&f, instance, rtype::SRV, Some(HOME)).is_some());
    assert!(ask_local(&d, "other.home.example.net", rtype::A).is_some());
    assert!(ask(&f, name, rtype::SRV, Some(HOME)).is_some());
    assert_eq!(f.shown.own_records, [""; 0]);
    // Switched off, the wildcard covers them as before.
    let mut c = c;
    c.local.companion_discovery = false;
    let (d, _) = found(&c, &two());
    assert!(ask_local(&d, "companion.home.example.net", rtype::A).is_some());
}

/// Only addresses of the home are told of a member: not one of an overlay, and the API listener's first.
#[test]
fn api_919_an_overlay_address_of_a_member_is_not_told() {
    let iface = |name: &str, ip: &str| wrendns_net::IfAddr {
        iface: name.into(),
        ip: ip.parse().unwrap(),
        prefix: 24,
        up: true,
    };
    let ifaces = [iface("eth0", "10.20.0.11"), iface("wg0", "10.99.0.1")];
    let of = |url: &str, adv: &[&str]| {
        let adv: Vec<String> = adv.iter().map(|a| (*a).to_owned()).collect();
        Node::of(url, &adv, |ip| near(ip, &ifaces))
            .unwrap()
            .addresses
    };
    let ip = |s: &str| vec![s.parse::<IpAddr>().unwrap()];
    let all = [
        "https://100.64.0.12:1",
        "https://10.99.0.12:1",
        "https://198.51.100.12:1",
        "https://10.20.0.12:1",
    ];
    assert_eq!(of("https://100.64.0.12", &all), ip("10.20.0.12"));
    assert_eq!(of("https://10.99.0.12", &all), ip("10.20.0.12"));
    assert_eq!(of("https://10.20.0.13", &all), ip("10.20.0.13"));
    assert_eq!(
        of("https://pi-b.example.org", &all[..3]),
        Vec::<IpAddr>::new()
    );
}

/// A published name is an administrator's too.
#[test]
fn api_919_a_published_name_wins() {
    let c = cfg("");
    let (data, _) = LocalData::from_config(&c);
    let none = LocalData::default();
    let published = [(
        "Companion.home.example.net.".to_owned(),
        "198.51.100.9".parse().unwrap(),
    )];
    let home = Home {
        local: &data,
        zones: Vec::new(),
        devices: &none,
        published: &published,
    };
    let f = work_out(&c, &home, &two(), Vec::new(), true);
    let name = "companion.home.example.net";
    assert_eq!(f.shown.own_records, [name]);
    assert_eq!(ask(&f, name, rtype::A, Some(HOME)), None);
}

/// Both lists have the same companions: only those that can be found and that answer now.
#[test]
fn api_919_the_lists_have_only_companions_that_can_be_found() {
    let mut c = cfg("");
    let mut silent = grant("silent", true, &[443]);
    silent.records = None;
    c.name_grant = vec![
        grant("films", true, &[443, 8082]),
        grant("hidden", false, &[443]),
        silent,
        // No service name, so nothing to list.
        grant("ldap", true, &[]),
    ];
    let (d, f) = found(&c, &two());
    let types = "_services._dns-sd._udp.home.example.net";
    let (_, ptrs) = ask(&f, types, rtype::PTR, Some(HOME)).unwrap();
    assert_eq!(
        ptrs,
        [
            (rtype::PTR, wire("_wrendns._tcp.home.example.net")),
            (rtype::PTR, wire("_films._tcp.home.example.net")),
        ]
    );
    let services = doc(&f)["services"].clone();
    assert_eq!(
        services,
        serde_json::json!([
            { "id": "films", "name": "The films", "type": "_films._tcp", "host": "films.home.example.net",
              "port": 443, "url": "https://films.home.example.net" },
            // WrenDNS doesn't know how this port is opened, and doesn't guess.
            { "id": "films", "name": "The films", "type": "_films._tcp", "host": "films.home.example.net",
              "port": 8082 },
        ])
    );
    assert_eq!(f.shown.services, ["films"]);
    // For apps that browse: the instance with its SRV and TXT records.
    let instance = "films._films._tcp.home.example.net";
    assert_eq!(
        ask_local(&d, "_films._tcp.home.example.net", rtype::PTR)
            .unwrap()
            .1,
        [(rtype::PTR, wire(instance))]
    );
    assert_eq!(ask_local(&d, instance, rtype::SRV).unwrap().1.len(), 2);
    assert_eq!(
        ask_local(&d, instance, rtype::TXT).unwrap().1,
        [(rtype::TXT, b"\x06path=/".to_vec())]
    );
    let hidden = "_hidden._tcp.home.example.net";
    assert_eq!(ask_local(&d, hidden, rtype::PTR).unwrap().1.len(), 0);
    assert_eq!(ask_local(&d, hidden, rtype::SRV).unwrap().1.len(), 1);

    // A companion whose names are set aside for another record isn't listed.
    c.record =
        cfg("[[record]]\nname = \"films.home.example.net\"\ntype = \"A\"\nvalue = \"10.20.0.9\"\n")
            .record;
    let (_, f) = found(&c, &two());
    assert_eq!(f.shown.services, [""; 0]);
    let ptr = "[[record]]\nname = \"_films._tcp.home.example.net\"\ntype = \"PTR\"\nvalue = \"x.example.org\"\n";
    c.record = cfg(ptr).record;
    let (_, f) = found(&c, &two());
    assert_eq!(f.shown.services, [""; 0], "nor for a PTR record");
}

/// The address to open comes from the companion's menu entry when that is at the same host.
#[test]
fn api_919_the_menu_entry_says_how_a_service_is_opened() {
    let entry = |upstream: &str| {
        let mut c = cfg(&format!(
            "[[companion]]\nid = \"films\"\nlabel = \"Films\"\nlink = true\nrecord = \"own\"\naddress = [\"10.20.0.80\"]\nupstream = \"{upstream}\"\n"
        ));
        c.name_grant = vec![grant("films", true, &[8443])];
        doc(&found(&c, &two()).1)["services"][0]["url"].clone()
    };
    assert_eq!(
        entry("https://films.home.example.net:8443"),
        "https://films.home.example.net:8443"
    );
    assert!(entry("https://films.example.org:8443").is_null());
}

/// One address, and all together, have a limit in each minute; a whole /64 counts as one address.
#[test]
fn api_919_the_calls_are_limited() {
    let a = Askers::default();
    let now = 1_800_000_000;
    let ip = |s: String| s.parse::<IpAddr>().unwrap();
    for n in 0..PER_ADDRESS {
        a.let_in(ip(format!("fd00::{n:x}")), now).unwrap();
    }
    let no = a.let_in(ip("fd00::ffff".into()), now).unwrap_err();
    assert_eq!(no.code, Code::RateLimited);
    for n in PER_ADDRESS..PER_NODE {
        a.let_in(ip(format!("10.0.{}.{}", n / 200, n % 200 + 1)), now)
            .unwrap();
    }
    assert!(a.let_in(ip("10.9.9.9".into()), now).is_err());
    a.let_in(ip("10.9.9.9".into()), now + 60).unwrap();
}
