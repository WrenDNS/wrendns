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

/// What a lookup said that found no address for the home's domain of `cfg`.
fn no_public(cfg: &Config) -> Known {
    Known::new(&name_grant::zone(cfg).unwrap_or_default(), Vec::new())
}

/// The local data of `cfg` and what is found with it.
fn found(cfg: &Config, nodes: &[Node]) -> (LocalData, Found) {
    found_knowing(cfg, nodes, &no_public(cfg))
}

fn found_knowing(cfg: &Config, nodes: &[Node], known: &Known) -> (LocalData, Found) {
    // The nodes of these tests advertise the addresses that they are reached at.
    let at: Vec<IpAddr> = nodes.iter().flat_map(|n| n.addresses.clone()).collect();
    found_seeing(cfg, nodes, &Seen { known, nodes: &at })
}

fn found_seeing(cfg: &Config, nodes: &[Node], seen: &Seen<'_>) -> (LocalData, Found) {
    let (data, report) = LocalData::from_config(cfg);
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let none = LocalData::default();
    let home = Home {
        local: &data,
        zones: Vec::new(),
        devices: &none,
        published: &[],
        located: None,
    };
    let v6 = vec![("2001:db8:7::1".parse().unwrap(), 64)];
    let f = work_out(cfg, &home, nodes, v6, true, seen);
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
    let plain = Node::of("http://10.20.0.11:8053", &[], |_| true).unwrap();
    assert!(!plain.https);
    let (_, f) = found(&cfg(""), &[plain]);
    assert_eq!(f.shown.state, "no_address");
    assert_eq!(
        ask(&f, "companion.home.example.net", rtype::A, Some(HOME)),
        None
    );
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
        located: None,
    };
    let seen = Seen {
        known: &Known::default(),
        nodes: &[],
    };
    let f = work_out(&c, &home, &two(), Vec::new(), true, &seen);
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

const APEX: &str = "home.example.net";
const VIP: &str =
    "[[record]]\nname = \"dns.home.example.net\"\ntype = \"A\"\nvalue = \"10.20.0.53\"\n";

/// `local` lines with `tables` of records and the like.
fn with(lines: &str, tables: &str) -> Config {
    let toml = BASE.replace("[api.tls]", &format!("{lines}\n[api.tls]"));
    wrendns_config::Loader::new()
        .toml_str("t.toml", format!("{toml}{tables}"))
        .load()
        .unwrap()
        .config
}

fn v4(last: u8) -> (u16, Vec<u8>) {
    (rtype::A, vec![10, 20, 0, last])
}

/// What the home's domain answers from `HOME`.
fn at_apex(f: &Found, qtype: u16) -> Answer {
    ask(f, APEX, qtype, Some(HOME))
}

/// Two members as the cluster lists them, the second the primary; `down` wasn't heard from lately.
fn members(down: &str) -> Vec<Node> {
    let now = 1_000_000;
    let member = |id: &str, at: &str, primary: bool| Member {
        node_id: id.into(),
        api_url: format!("https://{at}"),
        primary,
        last_seen_ms: if id == down { 0 } else { now },
        ..Member::default()
    };
    let list = vec![
        member("b", "10.20.0.12", true),
        member("a", "10.20.0.11", false),
    ];
    peers(list, now, false, |ip| near(ip, &[]))
}

/// REQ: DNS-911 - the home's domain answers with the cluster's shared address, which stays when a node is
/// down. Another type that says where to connect is no data; other types are left to whoever has them.
#[test]
fn dns_911_the_home_domain_answers_with_the_shared_address() {
    let shared = with("shared_name = \"dns.home.example.net\"", VIP);
    let cloud = cfg("[cloud]\nhome_addresses = [\"10.20.0.53\"]\n");
    for c in [shared, cloud] {
        for nodes in [members(""), members("b")] {
            let (_, f) = found(&c, &nodes);
            assert_eq!(at_apex(&f, rtype::A), Some((rcode::NOERROR, vec![v4(53)])));
            for none in [rtype::AAAA, rtype::HTTPS, rtype::SVCB] {
                assert_eq!(at_apex(&f, none), Some((rcode::NOERROR, vec![])), "{none}");
            }
            for theirs in [rtype::MX, rtype::TXT, rtype::NS, rtype::SOA, rtype::ANY] {
                assert_eq!(at_apex(&f, theirs), None, "{theirs}");
            }
            assert_eq!(ask(&f, "www.home.example.net", rtype::A, Some(HOME)), None);
            assert_eq!(ask(&f, "example.net", rtype::A, Some(HOME)), None);
        }
    }
}

/// REQ: DNS-911 - without a shared address it answers each node that is up, also when companions may not
/// find WrenDNS or the node has no HTTPS.
#[test]
fn dns_911_without_a_shared_address_the_nodes_answer_and_a_down_one_does_not() {
    let mut plain = cfg("");
    plain.api.tls = None;
    for c in [cfg(""), with("companion_discovery = false", ""), plain] {
        let (_, f) = found(&c, &members(""));
        assert_eq!(
            at_apex(&f, rtype::A),
            Some((rcode::NOERROR, vec![v4(11), v4(12)]))
        );
        let (_, f) = found(&c, &members("a"));
        assert_eq!(at_apex(&f, rtype::A), Some((rcode::NOERROR, vec![v4(12)])));
        // None is up, or none has an address: left as it was.
        let (_, f) = found(&c, &[]);
        assert_eq!(at_apex(&f, rtype::A), None);
    }
    // A node with another API port serves DNS all the same.
    let mut nodes = two();
    nodes.push(node("https://10.20.0.13:8443", "https://10.20.0.13:1"));
    let (_, f) = found(&cfg(""), &nodes);
    assert_eq!(at_apex(&f, rtype::A).unwrap().1.len(), 3);
}

/// REQ: DNS-911 - with IPv6 addresses only, AAAA answers and A is no data.
#[test]
fn dns_911_ipv6_only() {
    let at = "2001:db8:7::11";
    let (_, f) = found(
        &cfg(""),
        &[node(&format!("https://[{at}]"), "https://[::1]:1")],
    );
    // `near` of the test knows no interfaces, so a global address needs the node's own list.
    assert_eq!(at_apex(&f, rtype::AAAA), None);
    let (_, f) = found(&cfg(""), &[node("https://[fd00::11]", "https://[::1]:1")]);
    let want = "fd00::11".parse::<std::net::Ipv6Addr>().unwrap();
    assert_eq!(
        at_apex(&f, rtype::AAAA),
        Some((rcode::NOERROR, vec![(rtype::AAAA, want.octets().to_vec())]))
    );
    assert_eq!(at_apex(&f, rtype::A), Some((rcode::NOERROR, vec![])));
}

/// REQ: DNS-911 - a client outside the home, one on this machine and a relayed query are told nothing.
#[test]
fn dns_911_a_client_outside_the_home_is_told_nothing() {
    let (_, f) = found(&cfg(""), &two());
    for away in [
        Some("198.51.100.7"),
        Some("2001:db8:8::99"),
        Some("127.0.0.1"),
        None,
    ] {
        for t in [rtype::A, rtype::AAAA, rtype::HTTPS] {
            assert_eq!(ask(&f, APEX, t, away), None, "{away:?} {t}");
        }
    }
}

/// REQ: DNS-911, DNS-010 - what the owner set for the domain wins, one record of one type included; so does
/// a route or a rewrite; nothing without a domain or when switched off.
#[test]
fn dns_911_what_the_owner_set_wins() {
    let record = |t: &str, v: &str| {
        format!("[[record]]\nname = \"{APEX}\"\ntype = \"{t}\"\nvalue = \"{v}\"\n")
    };
    let route = "[[upstream_group]]\nname = \"corp\"\nmembers = []\n[[route]]\nupstream_group = \"corp\"\nmatch_suffix = [\"example.net\"]\n";
    let rewrite = "[[group]]\nname = \"default\"\n[[group.rewrite]]\ndomain = \"*.example.net\"\nanswer = \"10.20.0.9\"\n";
    for (why, tables) in [
        ("an A record", record("A", "10.20.0.99")),
        ("a TXT record", record("TXT", "hello")),
        (
            "a wildcard above",
            "[[record]]\nname = \"*.example.net\"\ntype = \"A\"\nvalue = \"10.20.0.99\"\n"
                .to_owned(),
        ),
        ("a route", route.to_owned()),
        ("a rewrite", rewrite.to_owned()),
    ] {
        let mut c = cfg("");
        let t: Config = toml::from_str(&tables).unwrap();
        c.record = t.record;
        c.route = t.route;
        c.group = t.group;
        let (_, f) = found(&c, &two());
        for t in [rtype::A, rtype::AAAA, rtype::HTTPS] {
            assert_eq!(at_apex(&f, t), None, "{why} {t}");
        }
    }
    // A rewrite of the names below doesn't cover the domain itself.
    let mut c = cfg("");
    let t: Config =
        toml::from_str(&rewrite.replace("*.example.net", "*.home.example.net")).unwrap();
    c.group = t.group;
    assert!(at_apex(&found(&c, &two()).1, rtype::A).is_some());

    let mut no_domain = cfg("");
    no_domain.local.device_domain = None;
    for c in [no_domain, with("home_domain_answer = false", "")] {
        let (_, f) = found(&c, &two());
        assert_eq!(at_apex(&f, rtype::A), None);
        assert!(f.names(Some(HOME.parse().unwrap())).is_none());
    }
}

/// REQ: DNS-911 - the nodes are named by names that exist in the domain, the primary's first: the one a node
/// announces or the one the reverse record of its address says. Without either, the shared name.
#[test]
fn dns_911_the_nodes_are_named_by_names_that_exist() {
    let home = HOME.parse().ok();
    let names = |c: &Config, nodes: &[Node]| -> Vec<String> {
        let (_, f) = found(c, nodes);
        f.names(home).map_or_else(Vec::new, |a| {
            a.servers()
                .iter()
                .map(|n| n.display().to_string())
                .collect()
        })
    };
    let records = "[[record]]\nname = \"pi-a.home.example.net\"\ntype = \"A\"\nvalue = \"10.20.0.11\"\n[[record]]\nname = \"pi-b.home.example.net\"\ntype = \"A\"\nvalue = \"10.20.0.12\"\n";
    // `two()`: neither announces a name of the home, the reverse records give them.
    let c = with("", records);
    let mut nodes = members("");
    assert!(nodes[1].primary);
    let got = names(&c, &nodes);
    assert_eq!(got.len(), 2, "{got:?}");
    assert!(
        got[0].starts_with("pi-b.") && got[1].starts_with("pi-a."),
        "{got:?}"
    );
    // An announced name counts when it has an address.
    nodes[0].name = Some("nope.home.example.net".into());
    assert_eq!(names(&c, &nodes), got);
    // No name of their own: the shared name, else the companions' name, else none.
    let shared = with("shared_name = \"dns.home.example.net\"", VIP);
    assert!(names(&shared, &two())[0].starts_with("dns."));
    assert!(names(&cfg(""), &two())[0].starts_with("companion."));
    let none = names(&with("companion_discovery = false", ""), &two());
    assert_eq!(none, [""; 0]);
}

/// REQ: DNS-911 - the SOA and name servers of the domain are answered only where no public zone can be, and
/// name the primary, not `localhost.`.
#[test]
fn dns_911_soa_and_name_servers_of_a_private_domain() {
    let private = |domain: &'static str| {
        let mut c = cfg("");
        c.local.device_domain = Some(domain.into());
        found(&c, &members("")).1
    };
    for domain in ["home.arpa", "lan", "cabin.home.arpa", "site.internal"] {
        let f = private(domain);
        let server = wire(&format!("companion.{domain}"));
        let (rc, ns) = ask(&f, domain, rtype::NS, Some(HOME)).unwrap();
        assert_eq!(
            (rc, ns),
            (rcode::NOERROR, vec![(rtype::NS, server.clone())])
        );
        let (_, soa) = ask(&f, domain, rtype::SOA, Some(HOME)).unwrap();
        assert!(soa[0].1.starts_with(&server), "{domain}: the MNAME");
        assert_eq!(ask(&f, domain, rtype::NS, Some("198.51.100.7")), None);
        for other in [rtype::MX, rtype::TXT] {
            let none = Some((rcode::NOERROR, vec![]));
            assert_eq!(ask(&f, domain, other, Some(HOME)), none, "{domain}");
            assert_eq!(ask(&f, domain, other, Some("198.51.100.7")), None);
        }
    }
    // It may be in a public zone: left to it.
    for domain in [APEX, "example.net"] {
        let f = private(domain);
        assert_eq!(ask(&f, domain, rtype::NS, Some(HOME)), None);
        assert_eq!(ask(&f, domain, rtype::SOA, Some(HOME)), None);
    }
    // A made-up SOA gets the primary's name, a zone file's own stays.
    let f = private("home.arpa");
    let a = f.names(HOME.parse().ok()).unwrap();
    let mut buf = [0; crate::zone_apex::SOA_MAX];
    let made = [
        wire("localhost"),
        wire("hostmaster.corp.example"),
        vec![0; 20],
    ]
    .concat();
    let named = a.name_primary(&made, &mut buf);
    assert!(named.starts_with(&wire("companion.home.arpa")));
    assert!(named.ends_with(&made[wire("localhost").len()..]));
    let own = [wire("ns1.corp.example"), vec![0; 20]].concat();
    assert_eq!(
        a.name_primary(&own, &mut [0; crate::zone_apex::SOA_MAX]),
        own
    );
}

/// REQ: DNS-911 - not set, an address is answered only after a lookup that found no other server: public
/// or private. "Always" answers whatever is known and "never" adds nothing. The card is told which of
/// these it is.
#[test]
fn dns_911_another_address_is_left_alone_until_someone_says_always() {
    let at = |a: &str| a.parse::<IpAddr>().unwrap();
    let of = |list: &[&str]| Known::new(APEX, list.iter().map(|a| at(a)).collect());
    let unknown = Known::default();
    let other = Known::new("example.org", Vec::new());
    let none = of(&[]);
    let public = of(&["192.0.2.7"]);
    let private = of(&["192.168.1.80"]);
    let both = of(&["192.168.1.80", "192.0.2.7"]);
    // WrenDNS's own: the shared address, which is answered here, and those of the two nodes.
    let ours = of(&["10.20.0.53", "10.20.0.11", "10.20.0.12"]);
    let ours_and_one = of(&["10.20.0.53", "192.168.1.80"]);
    let set = |line: &str| {
        with(
            &format!("shared_name = \"dns.home.example.net\"\n{line}"),
            VIP,
        )
    };
    let automatic = set("");
    let always = set("home_domain_answer = true");
    let never = set("home_domain_answer = false");
    for (c, known, state, answers, public_ones, others) in [
        (&automatic, &unknown, "looking", false, 0, 0),
        (&automatic, &other, "looking", false, 0, 0),
        (&automatic, &none, "answers", true, 0, 0),
        (&automatic, &public, "public_address", false, 1, 0),
        (&automatic, &private, "other_server", false, 0, 1),
        (&automatic, &both, "public_address", false, 1, 1),
        (&automatic, &ours, "answers", true, 0, 0),
        (&automatic, &ours_and_one, "other_server", false, 0, 1),
        (&always, &unknown, "answers", true, 0, 0),
        (&always, &public, "answers", true, 1, 0),
        (&always, &private, "answers", true, 0, 1),
        (&never, &none, "off", false, 0, 0),
    ] {
        let (_, f) = found_knowing(c, &two(), known);
        let why = format!("{:?} {known:?}", c.local.home_domain_answer);
        assert_eq!(f.home.state, state, "{why}");
        assert_eq!(f.home.public.len(), public_ones, "{why}");
        assert_eq!(f.home.others.len(), others, "{why}");
        assert_eq!(
            f.home.addresses,
            if answers {
                vec![at("10.20.0.53")]
            } else {
                vec![]
            }
        );
        for t in [rtype::A, rtype::AAAA, rtype::HTTPS] {
            assert_eq!(at_apex(&f, t).is_some(), answers, "{why} {t}");
        }
        assert_eq!(
            f.holds_home(&f.apex.domain().clone(), Some(at(HOME))),
            answers,
            "{why}"
        );
        // The nodes are named in the other zones' SOA either way, but not when switched off.
        assert_eq!(f.names(Some(at(HOME))).is_some(), state != "off", "{why}");
        // The upstreams are asked unless the setting is "never".
        assert_eq!(f.asks(), (state != "off").then_some(APEX), "{why}");
    }
}

/// REQ: DNS-911 - what a member advertises is WrenDNS's own, also while it is down: an upstream that gives
/// it names no other server. What the URL of its API says isn't: that may be a proxy's.
#[test]
fn dns_911_the_nodes_own_addresses_are_the_advertised_ones() {
    let at = |a: &str| a.parse::<IpAddr>().unwrap();
    let advertised = [
        "https://10.20.0.11:8443".to_owned(),
        "https://10.20.0.12:8443".to_owned(),
        "https://pi-c.example.org:8443".to_owned(),
        "https://198.51.100.12:8443".to_owned(),
    ];
    // Also every address of an interface of this node that is up.
    let interface = |ip: &str, up: bool| wrendns_net::IfAddr {
        iface: "eth0".into(),
        ip: at(ip),
        prefix: 24,
        up,
    };
    let here = [interface("10.20.0.7", true), interface("10.20.0.8", false)];
    let own = node_addresses(&here, advertised.iter());
    assert_eq!(own, ["10.20.0.7", "10.20.0.11", "10.20.0.12"].map(at));
    // `b` is down: it is not among the nodes. 10.20.0.80 is a proxy in front of the nodes' API.
    for (address, nodes, state) in [
        ("10.20.0.12", own.as_slice(), "answers"),
        ("10.20.0.12", &[], "other_server"),
        ("10.20.0.80", own.as_slice(), "other_server"),
    ] {
        let known = Known::new(APEX, vec![at(address)]);
        let c = with("shared_name = \"dns.home.example.net\"", VIP);
        let seen = Seen {
            known: &known,
            nodes,
        };
        let (_, f) = found_seeing(&c, &members("b"), &seen);
        assert_eq!(f.home.state, state, "{address} {nodes:?}");
    }
}

/// REQ: DNS-911 - a domain that no public zone can have is looked up too: a gateway can name a server at
/// home there, which is left alone, and then nothing at the domain is answered from here.
#[test]
fn dns_911_a_domain_that_no_public_zone_can_have_is_looked_up_too() {
    for domain in ["home.lan", "home.arpa", "lan", "site.internal"] {
        let private = |line: &str| {
            let mut c = with(line, "");
            c.local.device_domain = Some(domain.into());
            c
        };
        let theirs = Known::new(domain, vec!["192.168.1.80".parse().unwrap()]);
        for (known, state) in [
            (Known::default(), "looking"),
            (theirs.clone(), "other_server"),
        ] {
            let (_, f) = found_knowing(&private(""), &two(), &known);
            assert_eq!((f.home.state, f.asks()), (state, Some(domain)), "{domain}");
            for t in [
                rtype::A,
                rtype::AAAA,
                rtype::HTTPS,
                rtype::SOA,
                rtype::NS,
                rtype::MX,
                rtype::TXT,
            ] {
                assert_eq!(ask(&f, domain, t, Some(HOME)), None, "{domain} {state} {t}");
            }
        }
        let (_, f) = found(&private(""), &two());
        assert_eq!(f.home.state, "answers", "{domain}");
        assert!(
            ask(&f, domain, rtype::SOA, Some(HOME)).is_some(),
            "{domain}"
        );
        let (_, f) = found_knowing(&private("home_domain_answer = true"), &two(), &theirs);
        assert_eq!(f.home.state, "answers", "{domain}");
        assert_eq!(f.home.others.len(), 1, "{domain}");
    }
}

/// REQ: DNS-911 - a domain with a zone of the owner's for all clients is never asked upstream: it answers at
/// once. What else the owner set is named, and nobody is asked then either.
#[test]
fn dns_911_what_the_owner_has_is_not_looked_up() {
    let unknown = Known::default();
    let state = |c: &Config| {
        let (_, f) = found_knowing(c, &two(), &unknown);
        (f.home.state, f.asks().map(str::to_owned))
    };
    let zone = format!(
        "[[zone]]\nname = \"{APEX}\"\n[[zone.record]]\nname = \"x.{APEX}\"\ntype = \"A\"\nvalue = \"10.20.0.9\"\n"
    );
    assert_eq!(state(&cfg(&zone)), ("answers", None));
    let record = format!("[[record]]\nname = \"{APEX}\"\ntype = \"A\"\nvalue = \"10.20.0.99\"\n");
    assert_eq!(state(&cfg(&record)), ("own_record", None));
    for (why, tables) in [
        (
            "own_route",
            "[[upstream_group]]\nname = \"corp\"\nmembers = []\n[[route]]\nupstream_group = \"corp\"\nmatch_suffix = [\"example.net\"]\n",
        ),
        (
            "own_rewrite",
            "[[group]]\nname = \"default\"\n[[group.rewrite]]\ndomain = \"*.example.net\"\nanswer = \"10.20.0.9\"\n",
        ),
    ] {
        let t: Config = toml::from_str(tables).unwrap();
        let mut c = cfg("");
        c.route = t.route;
        c.group = t.group;
        assert_eq!(state(&c), (why, None));
    }
    let mut no_domain = cfg("");
    no_domain.local.device_domain = None;
    assert_eq!(state(&no_domain), ("no_domain", None));
    let (_, f) = found(&cfg(""), &[]);
    assert_eq!(f.home.state, "no_address");
}

/// A `[[location]]` whose subtree is `<slug>.<domain>`, at the home's addresses.
fn location(slug: &str, domain: &str) -> String {
    format!(
        "[[location]]\nslug = \"{slug}\"\ndomain = \"{domain}\"\nnetworks = [\"10.20.0.0/24\"]\nflat_names = false\n"
    )
}

fn device(name: &str) -> String {
    format!("[[client]]\nname = \"{name}\"\nmatch = [\"10.20.0.30\"]\n")
}

/// What devices say of themselves: the tables of routers, own DHCPv4 leases and mDNS, this node's and
/// the peers'.
#[derive(Default)]
struct Learned {
    routers: [crate::devices::Leases; 2],
    dhcp: [crate::devices::Leases; 2],
    mdns: [crate::devices::Leases; 2],
}

/// The device names of `cfg` as the node composes them with its locations.
fn located(cfg: &Config) -> crate::device_dns::DeviceNames {
    located_with(cfg, &Learned::default())
}

fn located_with(cfg: &Config, learned: &Learned) -> crate::device_dns::DeviceNames {
    let (local, _) = LocalData::from_config(cfg);
    let policy = crate::pipeline::Policy::from_config(cfg, local);
    let [r0, r1] = &learned.routers;
    let [d0, d1] = &learned.dhcp;
    let [m0, m1] = &learned.mdns;
    let inputs = crate::device_dns::Inputs {
        clients: &policy.clients,
        routers: [r0, r1],
        dhcp: [d0, d1],
        mdns: [m0, m1],
    };
    let plan = (*policy.locations).clone();
    let resolved = crate::locations::Resolved::resolve(&plan, &[], &[]);
    let domain = cfg.local.device_domain.as_ref().map_or("", |d| d.as_str());
    let composed = crate::device_dns::compose(
        &inputs,
        domain,
        Some(crate::device_dns::Located {
            plan: &plan,
            resolved: &resolved,
        }),
    );
    let uses: Vec<_> = plan.locs.iter().map(|_| Arc::default()).collect();
    crate::device_dns::build_located(composed, 60, &plan, &resolved, &uses)
}

/// The device names with what is found for the home's domain, as the query path has them.
fn with_locations(cfg: &Config, known: &Known) -> (crate::device_dns::DeviceNames, HomeStatus) {
    found_for(cfg, known, located(cfg))
}

fn found_for(
    cfg: &Config,
    known: &Known,
    mut names: crate::device_dns::DeviceNames,
) -> (crate::device_dns::DeviceNames, HomeStatus) {
    let (data, _) = LocalData::from_config(cfg);
    let none = LocalData::default();
    let nodes = two();
    let at: Vec<IpAddr> = nodes.iter().flat_map(|n| n.addresses.clone()).collect();
    let home = Home {
        local: &data,
        zones: Vec::new(),
        devices: &none,
        published: &[],
        located: Some(&names),
    };
    let seen = Seen { known, nodes: &at };
    let found = work_out(cfg, &home, &nodes, Vec::new(), true, &seen);
    let status = found.home.clone();
    names.companions = Arc::new(found);
    (names, status)
}

/// The code, the answers and the SOA of the authority section, from `HOME`.
type Full = Option<(u16, Vec<(u16, Vec<u8>)>, Option<Vec<u8>>)>;

fn full(names: &crate::device_dns::DeviceNames, name: &str, qtype: u16) -> Full {
    let q = query(name, qtype);
    let mut out = [0u8; 1500];
    let peer = Some(HOME.parse().unwrap());
    let len = names.answer(&parse_query(&q).unwrap(), peer, &mut out, None)?;
    let resp = &out[..len];
    let all: Vec<_> = records(resp).unwrap().map(Result::unwrap).collect();
    let answers = all
        .iter()
        .filter(|r| r.section == Section::Answer)
        .map(|r| (r.rtype, r.rdata(resp).to_vec()))
        .collect();
    let soa = all
        .iter()
        .find(|r| r.section == Section::Authority && r.rtype == rtype::SOA)
        .map(|r| r.rdata(resp).to_vec());
    Some((summarize(resp).unwrap().rcode, answers, soa))
}

/// Asserts that `name` exists and has nothing of `qtype`, said with an SOA.
fn no_data(names: &crate::device_dns::DeviceNames, name: &str, qtype: u16) {
    let (rc, answers, soa) = full(names, name, qtype).unwrap();
    assert_eq!((rc, answers), (rcode::NOERROR, vec![]), "{name} {qtype}");
    assert!(soa.is_some(), "{name} {qtype}");
}

fn nodes_a() -> Vec<(u16, Vec<u8>)> {
    [11, 12]
        .map(|last| (rtype::A, vec![10, 20, 0, last]))
        .to_vec()
}

fn answer_of(names: &crate::device_dns::DeviceNames, name: &str, qtype: u16) -> Answer {
    full(names, name, qtype).map(|(rc, answers, _)| (rc, answers))
}

/// REQ: DNS-911 - a location whose subtree has the home's domain holds nothing back: the address comes
/// after the lookup, the subtree says the rest (no data, with its SOA), and its devices answer as before.
#[test]
fn dns_911_a_location_of_the_same_name_holds_nothing_back() {
    let tables = location("home", "example.net") + &device("home");
    let c = with("", &tables);
    let (names, status) = with_locations(&c, &Known::default());
    assert_eq!(status.state, "looking");
    assert!(status.located);
    no_data(&names, APEX, rtype::A);

    let (names, status) = with_locations(&c, &no_public(&c));
    assert_eq!(status.state, "answers");
    assert_eq!(
        answer_of(&names, APEX, rtype::A),
        Some((rcode::NOERROR, nodes_a()))
    );
    for other in [
        rtype::AAAA,
        rtype::HTTPS,
        rtype::SVCB,
        rtype::SOA,
        rtype::NS,
        rtype::MX,
        rtype::TXT,
    ] {
        no_data(&names, APEX, other);
    }
    let device = "home.home.example.net";
    assert_eq!(
        answer_of(&names, device, rtype::A),
        answer_of(&located(&c), device, rtype::A)
    );
    assert_eq!(
        answer_of(&names, device, rtype::A),
        Some((rcode::NOERROR, vec![(rtype::A, vec![10, 20, 0, 30])]))
    );
    assert_eq!(
        full(&names, "nothing.home.example.net", rtype::A)
            .unwrap()
            .0,
        rcode::NXDOMAIN
    );

    // Another server has the name: left alone until "always".
    let public = Known::new(APEX, vec!["198.51.100.20".parse().unwrap()]);
    let (names, status) = with_locations(&c, &public);
    assert_eq!(status.state, "public_address");
    // The card is told that the location is why nothing upstream is reached by the name.
    assert!(status.located);
    no_data(&names, APEX, rtype::A);
    let always = with("home_domain_answer = true", &tables);
    let (names, status) = with_locations(&always, &public);
    assert_eq!(status.state, "answers");
    assert_eq!(
        answer_of(&names, APEX, rtype::A),
        Some((rcode::NOERROR, nodes_a()))
    );
}

/// REQ: DNS-911 - what of the owner's has the name still comes first, and the card is told what it is.
#[test]
fn dns_911_with_such_a_location_the_owners_own_is_named() {
    let at = location("home", "example.net");
    for (state, table) in [
        (
            "own_record",
            format!("[[record]]\nname = \"{APEX}\"\ntype = \"A\"\nvalue = \"10.20.0.99\"\n"),
        ),
        (
            "own_wildcard",
            "[[record]]\nname = \"*.example.net\"\ntype = \"A\"\nvalue = \"10.20.0.99\"\n"
                .to_owned(),
        ),
    ] {
        for lines in ["", "home_domain_answer = true"] {
            let c = with(lines, &(at.clone() + &table));
            let (names, status) = with_locations(&c, &no_public(&c));
            assert_eq!(status.state, state, "{lines}");
            assert_eq!(status.addresses, Vec::<IpAddr>::new());
            // The record itself is answered by the local data, before the device names.
            no_data(&names, APEX, rtype::A);
        }
    }
    let c = with("", &at);
    let data = LocalData::from_config(&c).0;
    let none = LocalData::default();
    let published = vec![(APEX.to_owned(), "198.51.100.9".parse().unwrap())];
    let home = Home {
        local: &data,
        zones: Vec::new(),
        devices: &none,
        published: &published,
        located: None,
    };
    assert_eq!(held(&c, &home, APEX), Some("own_public_name"));
    assert!(taken(&c, &home, APEX, APEX));
}

/// REQ: DNS-911 - a location above the home's domain keeps its zone: the domain has its address and
/// exists, whatever the type. A device that the location names like the domain comes first.
#[test]
fn dns_911_a_location_above_the_home_domain() {
    let above = location("example", "net");
    let c = with("", &above);
    // Another server has the name: the location's subtree says "no such name", and the card is told.
    let public = Known::new(APEX, vec!["198.51.100.20".parse().unwrap()]);
    let (names, status) = with_locations(&c, &public);
    assert_eq!(status.state, "public_address");
    assert!(status.located);
    assert_eq!(
        answer_of(&names, APEX, rtype::A),
        Some((rcode::NXDOMAIN, vec![]))
    );

    let (names, status) = with_locations(&c, &no_public(&c));
    assert_eq!(status.state, "answers");
    assert!(status.located);
    assert_eq!(
        answer_of(&names, APEX, rtype::A),
        Some((rcode::NOERROR, nodes_a()))
    );
    for other in [rtype::AAAA, rtype::SOA, rtype::NS, rtype::TXT] {
        no_data(&names, APEX, other);
    }

    let c = with("", &(above + &device("home")));
    let (names, status) = with_locations(&c, &no_public(&c));
    assert_eq!(status.state, "own_location_record");
    assert_eq!(
        answer_of(&names, APEX, rtype::A),
        Some((rcode::NOERROR, vec![(rtype::A, vec![10, 20, 0, 30])]))
    );
}

/// A `[[route]]` to `corp` for each suffix, and the configuration `c` with them.
fn routed(mut c: Config, suffixes: &[&str]) -> Config {
    let mut text = "[[upstream_group]]\nname = \"corp\"\nmembers = []\n".to_owned();
    for suffix in suffixes {
        let _ = std::fmt::Write::write_fmt(
            &mut text,
            format_args!("[[route]]\nupstream_group = \"corp\"\nmatch_suffix = [\"{suffix}\"]\n"),
        );
    }
    let t: Config = toml::from_str(&text).unwrap();
    c.upstream_group = t.upstream_group;
    c.route = t.route;
    c
}

/// A group's rewrite of `domain`, on the configuration `c`.
fn rewritten(mut c: Config, domain: &str) -> Config {
    let text = format!(
        "[[group]]\nname = \"default\"\n[[group.rewrite]]\ndomain = \"{domain}\"\nanswer = \"10.20.0.99\"\n"
    );
    c.group = toml::from_str::<Config>(&text).unwrap().group;
    c
}

/// REQ: DNS-911 - a location whose subtree has the domain is answered before anything is forwarded or
/// rewritten, so a route or a rewrite for the domain is never used there and holds nothing back: with the
/// location of the same name, and with one above it. Automatic still asks for another server first.
#[test]
fn dns_911_a_route_that_a_location_keeps_from_the_domain_holds_nothing_back() {
    let public = Known::new(APEX, vec!["198.51.100.20".parse().unwrap()]);
    for at in [location("home", "example.net"), location("example", "net")] {
        type With = fn(Config) -> Config;
        let cases: [(&str, With); 5] = [
            ("route for the domain", |c| routed(c, &[APEX])),
            ("route above it", |c| routed(c, &["example.net"])),
            ("both", |c| routed(c, &["example.net", APEX])),
            ("rewrite of it", |c| rewritten(c, APEX)),
            ("rewrite above it", |c| rewritten(c, "*.example.net")),
        ];
        for (what, add) in cases {
            let c = add(with("", &at));
            let (_, status) = with_locations(&c, &Known::default());
            assert_eq!(status.state, "looking", "{what} {at}");
            assert!(status.located);

            let (names, status) = with_locations(&c, &no_public(&c));
            assert_eq!(status.state, "answers", "{what} {at}");
            assert_eq!(
                answer_of(&names, APEX, rtype::A),
                Some((rcode::NOERROR, nodes_a())),
                "{what} {at}"
            );

            // Another server has the name: left alone until "always".
            let (_, status) = with_locations(&c, &public);
            assert_eq!(status.state, "public_address", "{what} {at}");
            let always = add(with("home_domain_answer = true", &at));
            let (names, status) = with_locations(&always, &public);
            assert_eq!(status.state, "answers", "{what} {at}");
            assert_eq!(
                answer_of(&names, APEX, rtype::A),
                Some((rcode::NOERROR, nodes_a()))
            );
        }
    }
}

/// REQ: DNS-911 - a route below the domain names nothing at it; a route or a rewrite for the domain or
/// above it wins where no location covers the domain, also beside a location below it.
#[test]
fn dns_911_a_route_wins_where_no_location_covers_the_domain() {
    let beside = [
        String::new(),
        location("lab", APEX),
        location("lab", "example.net"),
    ];
    for at in beside {
        for (suffixes, state) in [
            (vec![APEX], "own_route"),
            (vec!["example.net"], "own_route"),
            (vec!["sub.home.example.net"], "answers"),
        ] {
            let c = routed(with("", &at), &suffixes);
            let (_, status) = with_locations(&c, &no_public(&c));
            assert_eq!(status.state, state, "{suffixes:?} {at}");
            assert!(!status.located);
        }
        let c = rewritten(with("", &at), APEX);
        let (_, status) = with_locations(&c, &no_public(&c));
        assert_eq!(status.state, "own_rewrite", "{at}");
    }
    let c = routed(
        with("", &location("home", "example.net")),
        &["sub.home.example.net"],
    );
    let (_, status) = with_locations(&c, &no_public(&c));
    assert_eq!(status.state, "answers");
}

/// REQ: DNS-911 - a location below the home's domain changes nothing at it.
#[test]
fn dns_911_a_location_below_the_home_domain() {
    let c = with("", &(location("lab", APEX) + &device("nas")));
    let (names, status) = with_locations(&c, &no_public(&c));
    assert_eq!(status.state, "answers");
    assert!(!status.located);
    assert_eq!(
        answer_of(&names, APEX, rtype::A),
        Some((rcode::NOERROR, nodes_a()))
    );
    assert_eq!(
        answer_of(&names, "nas.lab.home.example.net", rtype::A),
        Some((rcode::NOERROR, vec![(rtype::A, vec![10, 20, 0, 30])]))
    );
    no_data(&names, "lab.home.example.net", rtype::A);
}

/// REQ: DNS-911 - a private domain that a location has: one zone, with one SOA and the nodes' name servers.
#[test]
fn dns_911_a_private_domain_with_a_location_has_one_soa() {
    let mut c = with("", &location("home", "arpa"));
    c.local.device_domain = Some("home.arpa".into());
    let (names, status) = with_locations(&c, &no_public(&c));
    assert_eq!(status.state, "answers");
    let (_, address, _) = full(&names, "home.arpa", rtype::A).unwrap();
    assert_eq!(address, nodes_a());
    let (_, soa, _) = full(&names, "home.arpa", rtype::SOA).unwrap();
    let (_, ns, _) = full(&names, "home.arpa", rtype::NS).unwrap();
    assert_eq!(soa.len(), 1);
    assert_ne!(ns.len(), 0);
    assert!(soa[0].1.starts_with(&ns[0].1), "the MNAME");
    for name in ["home.arpa", "nothing.home.arpa"] {
        let (_, answers, negative) = full(&names, name, rtype::TXT).unwrap();
        assert_eq!(answers, vec![]);
        assert_eq!(negative.as_ref(), Some(&soa[0].1), "{name}");
    }
    no_data(&names, "home.arpa", rtype::AAAA);
}

/// REQ: DNS-911 - a name that a device gave itself (router, own DHCPv4 lease, mDNS, this node's or a
/// peer's) never gets the home's domain from a location above it: the domain stays with the nodes, for
/// every type, and is nobody's "own record". Only a `[[client]]` name holds it.
#[test]
fn dns_911_a_name_a_device_gave_itself_never_gets_the_home_domain() {
    let guest: std::net::Ipv4Addr = "10.20.0.66".parse().unwrap();
    let said = || -> crate::devices::Leases {
        let lease = crate::devices::Lease {
            mac: "aa:bb:cc:00:00:66".into(),
            ip: guest,
            hostname: Some("Home".into()),
            ipv6: vec!["2001:db8:7::66".parse().unwrap()],
            expires: 0,
            router: None,
            offline: false,
        };
        [(guest, lease)].into()
    };
    let public = Known::new(APEX, vec!["198.51.100.20".parse().unwrap()]);
    for source in 0..6 {
        let mut learned = Learned::default();
        let tables = [&mut learned.routers, &mut learned.dhcp, &mut learned.mdns];
        *tables.into_iter().flatten().nth(source).unwrap() = said();
        for (lines, visibility) in [
            ("", ""),
            ("home_domain_answer = true", ""),
            ("", "visibility = \"private\"\n"),
        ] {
            let c = with(lines, &(location("example", "net") + visibility));
            let built = located_with(&c, &learned);
            assert_eq!(built.by_ip.get(&guest), None, "{source}");
            let (names, status) = found_for(&c, &no_public(&c), built);
            assert_eq!(status.state, "answers", "{source} {lines}");
            assert_eq!(
                answer_of(&names, APEX, rtype::A),
                Some((rcode::NOERROR, nodes_a())),
                "{source}"
            );
            // The nodes have no IPv6 address: not the device's in its place.
            no_data(&names, APEX, rtype::AAAA);
            // Nor while no address is added here.
            if lines.is_empty() {
                let (names, status) = found_for(&c, &public, located_with(&c, &learned));
                assert_eq!(status.state, "public_address");
                for qtype in [rtype::A, rtype::AAAA] {
                    assert_eq!(
                        answer_of(&names, APEX, qtype).map(|(_, a)| a),
                        Some(vec![]),
                        "{source}"
                    );
                }
            }
        }
    }
    // Another name of the same device, and the same name where it isn't the domain, are as before.
    let mut learned = Learned::default();
    learned.routers[0] = said();
    let built = located_with(&with("", &location("lab", "example.net")), &learned);
    assert_eq!(
        built.by_ip.get(&guest).map(String::as_str),
        Some("home.lab.example.net")
    );
    // The admin names the device at the router by its MAC address: that holds, as any `[[client]]` name.
    let by_mac = "[[client]]\nname = \"home\"\nmatch = [\"aa:bb:cc:00:00:66\"]\n";
    let c = with("", &(location("example", "net") + by_mac));
    let (names, status) = found_for(&c, &no_public(&c), located_with(&c, &learned));
    assert_eq!(status.state, "own_location_record");
    assert_eq!(
        answer_of(&names, APEX, rtype::A),
        Some((rcode::NOERROR, vec![(rtype::A, vec![10, 20, 0, 66])]))
    );
}
