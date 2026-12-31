// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917, DNS-010 (ADR-1237 points 5 and 6) - each refusal of the design's section 3.

use wrendns_config::name_grant::{NameGrant, Service};

use super::*;

const ZONE: &str = "home.example.net";
const HERE: &str = "10.20.0.80";
const MAC: &str = "02:00:5e:10:00:01";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn cfg(toml: &str) -> Config {
    wrendns_config::Loader::new()
        .toml_str(
            "t.toml",
            format!("[local]\ndevice_domain = \"{ZONE}\"\n{toml}"),
        )
        .env(Vec::<(String, String)>::new())
        .load()
        .map_err(|e| format!("{e:?}"))
        .unwrap()
        .config
}

fn lease(at: &str, mac: &str, name: Option<&str>) -> Lease {
    Lease {
        mac: mac.into(),
        ip: at.parse().unwrap(),
        hostname: name.map(Into::into),
        expires: 0,
        router: None,
        offline: false,
        ipv6: Vec::new(),
    }
}

fn tables(leases: Vec<Lease>) -> Tables {
    Tables::test(leases.into_iter().map(|l| (l.ip, l)).collect())
}

fn around(leases: Vec<Lease>) -> Around {
    Around {
        members: vec![ip("10.20.0.2")],
        interfaces: vec![(ip("10.20.0.2"), 24), (ip("2001:db8:1:2::2"), 64)],
        routers: vec![ip("10.20.0.1")],
        tables: tables(leases),
    }
}

/// What is taken of `label` for the asker, with `file` as the files and `all` as what is in force.
fn found(all: &Config, file: &Config, protected: &[&str], t: &Tables, label: &str) -> Found {
    let protected: Vec<String> = protected.iter().map(|s| (*s).to_owned()).collect();
    find(
        all,
        file,
        &protected,
        t,
        (&HostsIndex::read(all), &ZoneIndex::read(all)),
        ZONE,
        label,
        &Asker {
            id: "films-app",
            mac: Some(MAC),
            addresses: &[ip(HERE)],
        },
    )
}

/// REQ: API-917 (section 3) - only an address of the home that nobody else has.
#[test]
fn api_917_addresses_that_no_companion_gets() {
    let none = around(vec![]);
    for ok in [
        HERE,
        "192.168.1.5",
        "172.16.3.3",
        "fd00::80",
        "2001:db8:1:2::80",
    ] {
        assert!(check_address(ip(ok), Some(MAC), &none).is_ok(), "{ok}");
    }
    for bad in [
        "127.0.0.1",
        "169.254.1.1",
        "224.0.0.1",
        "0.0.0.0",
        "::1",
        "fe80::1",
        "ff02::1",
        "10.20.0.2",
        "::ffff:10.20.0.2",
        "10.20.0.1",
        "203.0.113.9",
        "100.64.0.9",
        "2001:db8:1:3::80",
        "64:ff9b::a14:50",
    ] {
        let p = check_address(ip(bad), Some(MAC), &none).unwrap_err();
        assert_eq!(p.code, Code::AddressRefused, "{bad}");
    }
    // The router gives it to another MAC now, to this one, and to one that is gone.
    let other = "02:00:5e:10:00:02";
    let a = around(vec![lease(HERE, other, None)]);
    let p = check_address(ip(HERE), Some(MAC), &a).unwrap_err();
    assert_eq!(p.reason_of(), Some("another_device"));
    assert!(check_address(ip(HERE), None, &a).is_ok(), "it says none");
    let a = around(vec![lease(HERE, &MAC.to_uppercase(), None)]);
    assert!(check_address(ip(HERE), Some(MAC), &a).is_ok());
    let mut old = lease(HERE, other, None);
    old.offline = true;
    assert!(check_address(ip(HERE), Some(MAC), &around(vec![old])).is_ok());
    let mut six = lease("10.20.0.7", other, None);
    six.ipv6 = vec!["2001:db8:1:2::80".parse().unwrap()];
    let a = around(vec![six]);
    assert!(check_address(ip("2001:db8:1:2::80"), Some(MAC), &a).is_err());
}

/// REQ: API-917 (section 3) - names of WrenDNS, of other companions, of records, zones and published names.
#[test]
fn api_917_names_that_belong_to_others() {
    let none = tables(vec![]);
    let empty = cfg("");
    let taken = |c: &Config, label: &str| {
        let f = found(c, c, &["pi-01.home.example.net", "pi-01"], &none, label);
        (!f.obstacles.is_empty(), f)
    };
    assert!(!taken(&empty, "films").0);
    assert!(taken(&empty, "pi-01").0);

    let hosts = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(hosts.path(), "10.20.0.9 films.home.example.net\n").unwrap();
    let in_hosts = {
        let mut c = cfg("");
        c.local.hosts_files =
            vec![wrendns_config::SafeString::new(hosts.path().to_str().unwrap()).unwrap()];
        c
    };
    let cases = vec![
        (
            "a record of the files, even with the same address",
            cfg(&format!(
                "[[record]]\nname = \"films.{ZONE}\"\ntype = \"A\"\nvalue = \"{HERE}\"\n"
            )),
        ),
        (
            "a service record of the files",
            cfg(&format!(
                "[[record]]\nname = \"_films-app._tcp.{ZONE}\"\ntype = \"TXT\"\nvalue = \"a=b\"\n"
            )),
        ),
        ("a hosts file", in_hosts),
        (
            "a zone's name",
            cfg(&format!(
                "[[zone]]\nname = \"{ZONE}\"\n[[zone.record]]\nname = \"films.{ZONE}\"\ntype = \"A\"\nvalue = \"10.20.0.9\"\n"
            )),
        ),
        (
            "another companion's own address",
            cfg(&format!(
                "[[companion]]\nid = \"xdr\"\nlabel = \"X\"\nupstream = \"https://films.{ZONE}\"\nrecord = \"own\"\ntls_pin = [\"webpki\"]\nlink = true\n"
            )),
        ),
        (
            "a location",
            cfg("[[location]]\nslug = \"films\"\nnetworks = [\"10.30.0.0/24\"]\n"),
        ),
    ];
    for (what, c) in cases {
        let (is, f) = taken(&c, "films");
        assert!(is, "{what}: {f:?}");
        assert_eq!(f.refusal().unwrap().code, Code::NameTaken, "{what}");
        assert!(!taken(&c, "cinema").0 || what.contains("service"), "{what}");
    }
    let mut other = cfg("");
    other.name_grant = vec![NameGrant {
        findable: false,
        name: "Other".into(),
        calls_from: None,
        id: "other".into(),
        label: "films".into(),
        records: None,
        mac: None,
    }];
    assert!(taken(&other, "films").0, "reserved, though not answered");
    other.name_grant[0].id = "films-app".into();
    assert!(!taken(&other, "films").0, "its own");
    // The entry of the same app has the name.
    let own = cfg(&format!(
        "[[companion]]\nid = \"films-app\"\nlabel = \"F\"\nupstream = \"https://films.{ZONE}\"\naddress = [\"{HERE}\"]\nrecord = \"managed\"\ntls_pin = [\"webpki\"]\nlink = true\n"
    ));
    assert!(!taken(&own, "films").0);
}

/// REQ: API-917 (section 3) - a device's name is the device's, unless the companion is that device.
#[test]
fn api_917_a_devices_name_is_the_devices() {
    let none = cfg("");
    let is = |c: &Config, l: Vec<Lease>| {
        let f = found(c, c, &[], &tables(l), "films");
        assert!(f.obstacles.iter().all(is_about_device), "{f:?}");
        !f.obstacles.is_empty()
    };
    let other = "02:00:5e:10:00:02";
    assert!(is(&none, vec![lease("10.20.0.9", other, Some("Films"))]));
    assert!(!is(&none, vec![lease(HERE, MAC, Some("films"))]), "itself");
    // REQ: API-917 (ADR-1237 point 19) - the MAC is only stated: the router gives this address to nobody, or the
    // MAC to another address.
    assert!(is(&none, vec![lease("10.20.0.9", MAC, Some("films"))]));
    let bound = lease(HERE, MAC, Some("x"));
    assert!(
        !is(
            &none,
            vec![bound.clone(), lease("10.20.0.9", MAC, Some("films"))]
        ),
        "one device with two addresses"
    );
    let mut old = lease("10.20.0.9", other, Some("films"));
    old.offline = true;
    assert!(!is(&none, vec![old]));
    let named = |m: &str| {
        cfg(&format!(
            "[[client]]\nname = \"Films\"\nmatch = [\"{m}\"]\n"
        ))
    };
    assert!(is(&named("10.20.0.9"), vec![]));
    assert!(!is(&named(HERE), vec![]));
    assert!(is(&named(MAC), vec![]), "only stated");
    assert!(!is(&named(MAC), vec![bound]));
}

/// REQ: API-917 (section 3) - what is taken over has just the content that the companion sets.
#[test]
fn api_917_a_takeover_compares_the_whole_content() {
    let names = name_grant::names("films-app", "films", ZONE);
    let set = RecordSet {
        addresses: vec![ip(HERE)],
        tcp: Service {
            ports: vec![443],
            txt: vec!["a=1".into(), "b=2".into()],
        },
        udp: Service::default(),
        ttl: 60,
    };
    let rec = |name: &str, t: &str, v: &str| {
        format!("[[record]]\nname = \"{name}\"\ntype = \"{t}\"\nvalue = \"{v}\"\n")
    };
    let host = rec(&names[0], "A", HERE);
    let srv = rec(&names[1], "SRV", &format!("0 5 443 {}.", names[0]));
    let txt = rec(&names[1], "TXT", "a=1") + &rec(&names[1], "TXT", "b=2");
    let ok = cfg(&format!("{host}{srv}{txt}"));
    assert_eq!(takeover(&ok, &names, &set).unwrap(), names[..2]);
    let none: [String; 0] = [];
    assert_eq!(takeover(&cfg(""), &names, &set).unwrap(), none);
    for bad in [
        rec(&names[0], "A", "10.20.0.81"),
        host.clone() + &rec(&names[0], "TXT", "x"),
        srv.clone(),
        srv.replace("443", "444") + &txt,
        rec(&names[2], "SRV", &format!("0 0 443 {}", names[0])),
    ] {
        assert!(takeover(&cfg(&bad), &names, &set).is_err(), "{bad}");
    }
}

#[test]
fn api_917_a_routers_address_is_read_from_its_url() {
    for (url, host) in [
        ("https://10.20.0.1", Some("10.20.0.1")),
        ("https://10.20.0.1:8443/x", Some("10.20.0.1")),
        ("http://[fd00::1]:80/", Some("fd00::1")),
        ("https://gw.home.example.net/", Some("gw.home.example.net")),
        ("https://", None),
    ] {
        assert_eq!(url_host(url).as_deref(), host, "{url}");
    }
}
