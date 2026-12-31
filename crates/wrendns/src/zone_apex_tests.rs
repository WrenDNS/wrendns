// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DNS-911 (ADR-1245) - which domains are the node's to speak for, and what a zone or a route of the
//! owner's changes. What is answered to whom is tested with how companions find WrenDNS
//! (`name_grants/beacon_tests.rs`, `beacon_flow_tests.rs`).

use wrendns_config::Config;
use wrendns_proto::{build_query, parse_query, rcode, summarize};

use super::*;

fn cfg(toml: &str) -> Config {
    wrendns_config::Loader::new()
        .toml_str("t.toml", toml)
        .load()
        .unwrap()
        .config
}

/// The apex of `domain` with one address, and what it answers for `qtype`: the code, the number of
/// answers and whether an SOA came with it.
fn ask(c: &Config, domain: &str, qtype: u16) -> Option<(u16, u16, bool)> {
    let name = |n: &str| NameBuf::from_presentation(n).unwrap();
    let addresses = vec!["10.20.0.53".parse().unwrap()];
    let servers = vec![name(&format!("pi-a.{domain}"))];
    let apex = Apex::new(c, domain, addresses, servers, false);
    let mut qb = [0u8; 512];
    let len = build_query(&mut qb, 1, &name(domain), qtype, 1, true, None).unwrap();
    let mut out = [0u8; 1500];
    let len = apex.answer(&parse_query(&qb[..len]).unwrap(), &mut out, None)?;
    let s = summarize(&out[..len]).unwrap();
    assert!(s.header.flags.aa());
    Some((s.rcode, s.answers, s.negative_ttl.is_some()))
}

#[test]
fn dns_911_only_a_name_that_cannot_be_public() {
    for yes in [
        "lan",
        "home.arpa",
        "a.home.arpa",
        "x.internal",
        "home.lan",
        "my.home",
        "a.corp",
    ] {
        assert!(never_public(yes), "{yes}");
    }
    for no in [
        "example.net",
        "home.example.net",
        "arpa.example",
        "notinternal.net",
    ] {
        assert!(!never_public(no), "{no}");
    }
}

/// REQ: DNS-911, DNS-018 - a `[[zone]]` at or above the domain says itself what its SOA is and that there
/// is no other address; a route doesn't take a zone's name away.
#[test]
fn dns_911_a_zone_of_the_owners() {
    let home = cfg("");
    assert_eq!(
        ask(&home, "home.arpa", rtype::A),
        Some((rcode::NOERROR, 1, false))
    );
    assert_eq!(
        ask(&home, "home.arpa", rtype::NS),
        Some((rcode::NOERROR, 1, false))
    );
    assert_eq!(
        ask(&home, "home.arpa", rtype::AAAA),
        Some((rcode::NOERROR, 0, true))
    );
    let zone = "[[zone]]\nname = \"home.arpa\"\n[[route]]\nupstream_group = \"g\"\nmatch_suffix = [\"home.arpa\"]\n[[upstream_group]]\nname = \"g\"\nmembers = []\n";
    let zoned: Config = toml::from_str(zone).unwrap();
    assert_eq!(
        ask(&zoned, "home.arpa", rtype::A),
        Some((rcode::NOERROR, 1, false))
    );
    for theirs in [rtype::NS, rtype::SOA, rtype::AAAA, rtype::MX] {
        assert_eq!(ask(&zoned, "home.arpa", theirs), None, "{theirs}");
    }
}

/// REQ: DNS-911 - where no public zone can have the domain, it exists: every other type is no data with the
/// SOA, not the upstream's "no such name". DS is the parent's. A domain that may be public keeps them.
#[test]
fn dns_911_other_types_of_a_private_domain_are_no_data() {
    let c = cfg("");
    for t in [rtype::MX, rtype::TXT, rtype::CAA, rtype::ANY] {
        assert_eq!(ask(&c, "lan", t), Some((rcode::NOERROR, 0, true)), "{t}");
        assert_eq!(ask(&c, "home.example.net", t), None, "{t}");
    }
    assert_eq!(ask(&c, "lan", rtype::DS), None);
}

/// REQ: DNS-911 - a `[[zone]]` for some groups leaves the other clients to the owner's route, so the route
/// wins; a zone for all clients has the name itself.
#[test]
fn dns_911_a_route_wins_over_a_zone_for_some_groups() {
    let owners = |groups: &str| {
        let text = format!(
            "[[zone]]\nname = \"home.arpa\"\n{groups}[[route]]\nupstream_group = \"g\"\nmatch_suffix = [\"home.arpa\"]\n"
        );
        let c: Config = toml::from_str(&text).unwrap();
        let domain = "home.arpa";
        Apex::new(&c, domain, vec![[10, 20, 0, 53].into()], Vec::new(), false).owners()
    };
    assert_eq!(owners("groups = [\"kids\"]\n"), Some("own_route"));
    assert_eq!(owners(""), None);
}
