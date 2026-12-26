// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-927 (ADR-1180 points 8 and 9) — which address the names of the DNS site get, and who gets
//! one. The query path with it is tested in `pipeline.rs`.

use wrendns_proto::{build_query, parse_query, summarize};

use super::super::hosted_cert;
use super::*;

const SITE: &str = "example-dns.wrendns.net";

/// A site with the setting `home`, for a node whose own network is `net`.
pub(crate) fn fixed(home: &str, net: &str) -> Sites {
    let toml = format!("[cloud]\nhome_addresses = [\"{home}\"]\nlan_networks = [\"{net}\"]\n");
    Sites {
        dns: Site::build(SITE, &cfg("0.0.0.0:853", &toml), &[], false),
        ui: None,
    }
}

fn cfg(dot: &str, more: &str) -> Config {
    let toml = format!("[[listen]]\nproto = \"dot\"\naddr = \"{dot}\"\n{more}");
    let loaded = wrendns_config::Loader::new()
        .toml_str("t", toml)
        .env(Vec::<(String, String)>::new())
        .load();
    loaded.unwrap().config
}

fn iface(name: &str, ip: &str, prefix: u8) -> IfAddr {
    IfAddr {
        iface: name.into(),
        ip: ip.parse().unwrap(),
        prefix,
        up: true,
    }
}

fn ask(site: &Site, name: &str, qtype: u16, peer: &str, gated: bool) -> Option<Vec<u8>> {
    let mut req = [0u8; 512];
    let n = NameBuf::from_presentation(name).unwrap();
    let len = build_query(&mut req, 7, &n, qtype, 1, true, None).unwrap();
    let q = parse_query(&req[..len]).unwrap();
    let mut out = [0u8; 512];
    let n = site.answer(&q, peer.parse().unwrap(), gated, &mut out, None)?;
    Some(out[..n].to_vec())
}

/// The address in the answer, `no data`, or `none` when there is no local answer.
fn address(site: &Site, qtype: u16, peer: &str) -> String {
    let Some(a) = ask(site, SITE, qtype, peer, false) else {
        return "none".into();
    };
    let s = summarize(&a).unwrap();
    assert_eq!(s.rcode, rcode::NOERROR);
    if s.answers == 0 {
        return "no data".into();
    }
    if qtype == rtype::A {
        let last: [u8; 4] = a[a.len() - 4..].try_into().unwrap();
        IpAddr::from(last).to_string()
    } else {
        let last: [u8; 16] = a[a.len() - 16..].try_into().unwrap();
        IpAddr::from(last).to_string()
    }
}

// Without the setting: the address of the interface that the client is on, and nobody else.
#[test]
fn cld_927_a_client_gets_this_nodes_address_on_its_own_network() {
    let ifaces = [
        iface("lo", "127.0.0.1", 8),
        iface("eth0", "192.0.2.5", 24),
        iface("eth0", "2001:db8:1::5", 64),
        iface("eth0", "fe80::5", 64),
        iface("eth0.20", "198.51.100.5", 24),
        iface("docker0", "203.0.113.1", 24),
        iface("eth1", "172.17.0.2", 16),
    ];
    let site = Site::build(SITE, &cfg("[::]:853", ""), &ifaces, false).unwrap();
    assert_eq!(address(&site, rtype::A, "192.0.2.77"), "192.0.2.5");
    assert_eq!(address(&site, rtype::AAAA, "192.0.2.77"), "2001:db8:1::5");
    assert_eq!(address(&site, rtype::A, "2001:db8:1::77"), "192.0.2.5");
    assert_eq!(address(&site, rtype::A, "198.51.100.77"), "198.51.100.5");
    assert_eq!(address(&site, rtype::AAAA, "198.51.100.77"), "no data");
    // A routed network, a container's and Docker's: the public answer, which works through the relay.
    for peer in ["10.0.0.9", "203.0.113.9", "172.17.0.9", "127.0.0.1"] {
        assert_eq!(address(&site, rtype::A, peer), "none", "{peer}");
    }
}

// Only an address where a phone finds the listener.
#[test]
fn cld_927_only_an_address_with_a_listener_is_answered() {
    let ifaces = [
        iface("eth0", "192.0.2.5", 24),
        iface("eth0", "192.0.2.6", 24),
        iface("eth0", "2001:db8:1::5", 64),
    ];
    let build = |dot: &str| Site::build(SITE, &cfg(dot, ""), &ifaces, false);
    let one = build("192.0.2.6:853").unwrap();
    assert_eq!(address(&one, rtype::A, "192.0.2.77"), "192.0.2.6");
    assert_eq!(address(&one, rtype::AAAA, "192.0.2.77"), "no data");
    let v4 = build("0.0.0.0:853").unwrap();
    assert_eq!(address(&v4, rtype::AAAA, "192.0.2.77"), "no data");
    assert!(build("127.0.0.1:853").is_none());
    assert!(build("0.0.0.0:8853").is_none(), "another port");
    let plain = wrendns_config::Loader::new()
        .toml_str("t", "[[listen]]\nproto = \"udp\"\naddr = \"0.0.0.0:53\"\n")
        .load()
        .unwrap()
        .config;
    assert!(Site::build(SITE, &plain, &ifaces, false).is_none());
    // In a container an address of a bridge network is one that no phone reaches.
    let bridge = [iface("eth0", "172.18.0.2", 16)];
    assert!(Site::build(SITE, &cfg("0.0.0.0:853", ""), &bridge, true).is_none());
    assert!(Site::build(SITE, &cfg("0.0.0.0:853", ""), &bridge, false).is_some());
}

// The cluster's setting wins for every client, and a family that it leaves out has no data.
#[test]
fn cld_927_the_setting_is_the_address_for_everyone_at_home() {
    let ifaces = [
        iface("eth0", "192.0.2.5", 24),
        iface("eth0", "2001:db8:1::5", 64),
    ];
    let set = "[cloud]\nhome_addresses = [\"192.0.2.10\"]\nlan_networks = [\"10.1.0.0/16\"]\n";
    let site = Site::build(SITE, &cfg("0.0.0.0:8853", set), &ifaces, true).unwrap();
    for peer in ["192.0.2.77", "10.1.2.3", "198.51.100.1"] {
        assert_eq!(address(&site, rtype::A, peer), "192.0.2.10", "{peer}");
        assert_eq!(address(&site, rtype::AAAA, peer), "no data", "{peer}");
    }
    // On a gated listener only for this node's own networks and those of `[cloud] lan_networks`.
    let gated = |peer| ask(&site, SITE, rtype::A, peer, true).is_some();
    assert!(gated("192.0.2.77") && gated("10.1.2.3") && !gated("198.51.100.1"));
}

// Every name below the site; nothing beside it; no data for every other type.
#[test]
fn cld_927_the_names_and_the_types() {
    let site = fixed("192.0.2.10", "192.0.2.0/24").dns.unwrap();
    let covered = |name: &str| ask(&site, name, rtype::A, "192.0.2.77", false).is_some();
    let client = "192.0.2.77".parse().unwrap();
    for (name, yes) in [
        (SITE, true),
        ("EXAMPLE-dns.WrenDNS.net", true),
        ("phone.example-dns.wrendns.net", true),
        ("a.b.example-dns.wrendns.net", true),
        ("example.wrendns.net", false),
        ("xexample-dns.wrendns.net", false),
        ("wrendns.net", false),
    ] {
        assert_eq!(covered(name), yes, "{name}");
        let n = NameBuf::from_presentation(name).unwrap();
        assert_eq!(site.covers(&n, client), yes, "{name}");
    }
    let a = ask(&site, SITE, rtype::A, "192.0.2.77", false).unwrap();
    assert!(a.windows(4).any(|w| w == TTL.to_be_bytes()));
    for qtype in [rtype::HTTPS, rtype::SVCB, rtype::TXT, rtype::MX, rtype::NS] {
        let a = ask(&site, SITE, qtype, "192.0.2.77", false).unwrap();
        let s = summarize(&a).unwrap();
        assert_eq!((s.rcode, s.answers), (rcode::NOERROR, 0), "{qtype}");
    }
}

// The query path sees a change at once, and the same site again is no change.
#[test]
fn cld_927_a_site_is_swapped_in_and_out() {
    let names = HostedNames::default();
    assert!(!names.set(Sites::default()));
    assert!(names.set(fixed("192.0.2.10", "192.0.2.0/24")));
    assert!(!names.set(fixed("192.0.2.10", "192.0.2.0/24")));
    assert!(names.on.load(Ordering::Relaxed) && names.sites().is_some());
    assert!(names.set(Sites::default()));
    assert!(!names.on.load(Ordering::Relaxed) && names.sites().is_none());
}

// From the first certificate on, and as long as its file is there: also after its end.
#[test]
fn cld_927_the_site_comes_from_the_certificate_file() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(
        "0.0.0.0:853",
        "[cloud]\nhome_addresses = [\"192.0.2.10\"]\n",
    );
    c.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
    assert!(current(&c).0.dns.is_none());
    let ca = hosted_cert::tests::ca();
    let files = HostedFiles::with_roots(dir.path(), Arc::default(), ca.roots());
    let key = files.next_key(SITE).unwrap();
    let chain = ca.chain(&key, |_| {});
    let asked = hosted_cert::Asked::Next;
    files
        .install(&chain, SITE, hosted_cert::tests::NOW, asked)
        .unwrap();
    assert_eq!(
        current(&c).0.dns.unwrap().names.main,
        NameBuf::from_presentation(SITE).unwrap()
    );
    files.keep_for(None);
    assert!(current(&c).0.dns.is_none());
}

/// The web UI's names for the node `UI`, with this configuration and these interfaces.
fn ui(more: &str, ifaces: &[IfAddr]) -> Option<Site> {
    let c = cfg("0.0.0.0:853", more);
    let doh = Listener {
        proto: ListenProto::Doh,
        ui: true,
        ..c.listen[0].clone()
    };
    let on_443 = Listener {
        addr: "0.0.0.0:443".parse().unwrap(),
        ..doh
    };
    Site::build_ui(UI, &[&on_443], &c, ifaces, false, false)
}

const UI: &str = "n-yl4ylhz6.example.wrendns.net";
const SHARED: &str = "example.wrendns.net";

// REQ: CLD-931 (ADR-1185 point 8) — the shared name has the home address, this node's label its own; both only
// for a client at home, and nothing beside them is answered.
#[test]
fn cld_931_the_ui_names_are_answered_at_home() {
    let ifaces = [
        iface("eth0", "192.0.2.5", 24),
        iface("eth0", "2001:db8:1::5", 64),
    ];
    let a = |site: &Site, name: &str, peer: &str| {
        let out = ask(site, name, rtype::A, peer, false)?;
        let last: [u8; 4] = out[out.len() - 4..].try_into().unwrap();
        Some(IpAddr::from(last).to_string())
    };
    let home = "192.0.2.77";
    let plain = ui("", &ifaces).unwrap();
    assert_eq!(a(&plain, SHARED, home).as_deref(), Some("192.0.2.5"));
    assert_eq!(a(&plain, UI, home).as_deref(), Some("192.0.2.5"));
    let with = "[cloud]\nhome_addresses = [\"192.0.2.10\"]\nlan_networks = [\"198.51.100.0/24\"]\n";
    let vip = ui(with, &ifaces).unwrap();
    assert_eq!(
        a(&vip, "EXAMPLE.wrendns.net", home).as_deref(),
        Some("192.0.2.10")
    );
    assert_eq!(
        a(&vip, UI, home).as_deref(),
        Some("192.0.2.5"),
        "never the shared one"
    );
    // A routed network of the home reaches the home address; which of the node's own it reaches is not known.
    assert_eq!(
        a(&vip, SHARED, "198.51.100.7").as_deref(),
        Some("192.0.2.10")
    );
    assert_eq!(a(&vip, UI, "198.51.100.7"), None);
    for site in [&plain, &vip] {
        assert_eq!(a(site, SHARED, "203.0.113.9"), None, "not at home");
        for other in [
            "n-tubjoxxv.example.wrendns.net",
            "pi-a.example.wrendns.net",
            "www.n-yl4ylhz6.example.wrendns.net",
            "example-dns.wrendns.net",
            "wrendns.net",
        ] {
            assert_eq!(a(site, other, home), None, "{other}");
        }
        for qtype in [rtype::HTTPS, rtype::SVCB, rtype::TXT] {
            let out = ask(site, SHARED, qtype, home, false).unwrap();
            assert_eq!(summarize(&out).unwrap().answers, 0);
        }
    }
    // No listener that passes the UI on: the public answer.
    let c = cfg("0.0.0.0:853", with);
    assert!(Site::build_ui(UI, &[], &c, &ifaces, false, false).is_none());
}

// REQ: CLD-931 — both sites are answered side by side, and each stops with its own certificate.
#[test]
fn cld_931_the_two_sites_stand_beside_each_other() {
    let names = HostedNames::default();
    let both = Sites {
        dns: fixed("192.0.2.10", "192.0.2.0/24").dns,
        ui: ui(
            "[cloud]\nhome_addresses = [\"192.0.2.10\"]\nlan_networks = [\"192.0.2.0/24\"]\n",
            &[],
        ),
    };
    let covers = |name: &str| {
        let n = NameBuf::from_presentation(name).unwrap();
        let sites = names.sites();
        sites.is_some_and(|s| s.covers(&n, "192.0.2.77".parse().unwrap()))
    };
    assert!(both.ui.is_some() && names.set(both.clone()));
    assert!(covers(SITE) && covers(SHARED));
    assert!(names.set(Sites { ui: None, ..both }));
    assert!(covers(SITE) && !covers(SHARED));
}

// REQ: CLD-931 (ADR-1185 point 5) — the bridge that a published port can hide everybody behind is not the home.
#[test]
fn cld_931_a_containers_network_is_not_the_home() {
    use crate::own_networks::cut_off;
    let c = cfg(
        "0.0.0.0:853",
        "[cloud]\nlan_networks = [\"198.51.100.0/24\"]\n",
    );
    let lets_in = |ifaces: &[IfAddr], cut_off: bool, peer: &str| {
        let peer = peer.parse().unwrap();
        ui_networks(&c, ifaces, cut_off)
            .iter()
            .any(|n| n.contains(peer))
    };
    // A bare host: its LAN, and not the bridges it has for containers.
    let host = [
        iface("eth0", "192.0.2.5", 24),
        iface("docker0", "203.0.113.1", 24),
        iface("eth1", "172.17.0.2", 16),
    ];
    assert!(lets_in(&host, false, "192.0.2.77"));
    assert!(!lets_in(&host, false, "203.0.113.9"));
    assert!(!lets_in(&host, false, "172.17.0.1"), "Docker's gateway");
    // A pod has no marker file; a bridged container has one. No interface of theirs counts.
    let pod = cut_off(true, false, false);
    let bridged = cut_off(false, true, false);
    for (net, prefix, gateway) in [
        ("10.10.0.2", 24, "10.10.0.1"),
        ("192.168.48.2", 20, "192.168.48.1"),
        ("172.20.0.2", 16, "172.20.0.1"),
        ("2001:db8:1::2", 64, "2001:db8:1::1"),
    ] {
        let ifaces = [iface("eth0", net, prefix)];
        for isolated in [pod, bridged] {
            assert!(!lets_in(&ifaces, isolated, gateway), "{net}");
            assert!(lets_in(&ifaces, isolated, "198.51.100.7"), "lan_networks");
        }
    }
    // A container on the host's network has the real LAN.
    let on_host = cut_off(false, true, true);
    let lan = [
        iface("eth0", "172.20.0.5", 24),
        iface("eth0", "2001:db8:1::5", 64),
    ];
    assert!(lets_in(&lan, on_host, "172.20.0.77"));
    assert!(lets_in(&lan, on_host, "2001:db8:1::77"));
}
