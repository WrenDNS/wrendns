// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-908, OPS-905, CLU-903 (T52.5) - the guard's reasons one by one, the DNS servers a device
//! gets, the one node that answers, and the messages that get no answer.

use wrendns_dhcp::wire6::parse6;

use super::*;
use crate::dhcp6::tests::message;

const MIN: i64 = 60_000;
const OWN: [u8; 4] = [0, 4, 1, 1];

fn ip(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

/// A view that passes every check.
fn ready() -> GuardView {
    GuardView {
        listening_ms: Some(10 * MIN),
        dns: vec![("eth0".to_owned(), vec![ip("fd00::53")])],
        ..GuardView::default()
    }
}

#[test]
fn ops_908_the_guard_refuses_for_each_reason_alone() {
    assert_eq!(refusals(&ready(), listen_min_ms(), false), vec![]);

    let v = GuardView {
        listening_ms: Some(10 * MIN - 1),
        ..ready()
    };
    assert_eq!(
        refusals(&v, listen_min_ms(), false),
        vec![Refusal::ListenLonger { secs: 1 }]
    );

    let v = GuardView {
        listening_ms: None,
        ..ready()
    };
    assert_eq!(
        refusals(&v, listen_min_ms(), false),
        vec![Refusal::NotListening]
    );

    // Privacy level 2 hides the identifier, never the refusal.
    let v = GuardView {
        servers_count: 1,
        ..ready()
    };
    let why = refusals(&v, listen_min_ms(), false);
    assert_eq!(
        why,
        vec![Refusal::OtherServer {
            count: 1,
            shown: vec![]
        }]
    );

    for dns in [vec![], vec![("eth0".to_owned(), vec![])]] {
        let v = GuardView { dns, ..ready() };
        assert_eq!(
            refusals(&v, listen_min_ms(), false),
            vec![Refusal::NoAddress]
        );
    }

    let v = GuardView {
        cluster: Some("two voters".to_owned()),
        ..ready()
    };
    assert_eq!(
        refusals(&v, listen_min_ms(), false),
        vec![Refusal::Cluster("two voters".to_owned())]
    );
    let v = GuardView {
        identifier: Some("disk full".to_owned()),
        ..ready()
    };
    assert_eq!(
        refusals(&v, listen_min_ms(), false),
        vec![Refusal::Identifier("disk full".to_owned())]
    );
}

#[test]
fn ops_908_a_node_that_answers_is_stopped_by_its_own_state_not_by_a_message() {
    let v = GuardView {
        listening_ms: Some(0),
        servers_count: 1,
        ..ready()
    };
    assert_eq!(refusals(&v, listen_min_ms(), true), vec![]);
    let v = GuardView {
        dns: vec![],
        cluster: Some("two voters".to_owned()),
        ..v
    };
    assert_eq!(refusals(&v, listen_min_ms(), true).len(), 2);
}

const TABLE: &str = "\
00000000000000000000000000000001 01 80 10 80       lo
fe800000000000000000000000000001 02 40 20 80     eth0
20010db8000000000000000000000001 02 40 00 00     eth0
20010db8000000000000000000000002 02 40 00 01     eth0
20010db8000000000000000000000003 02 40 00 20     eth0
fd000000000000000000000000000053 02 40 00 80     eth0
fd000000000000000000000000000054 02 40 00 40     eth0
fe800000000000000000000000000002 0a 40 20 80  docker0
fd000000000000000000000000000099 0a 40 00 80  docker0
20010db8000000000000000000000009 03 40 00 00     eth1
not a line
";

#[test]
fn ops_908_only_lan_links_are_joined_and_only_stable_addresses_count() {
    let links = lan_links(TABLE);
    assert_eq!(
        links,
        vec![LinkAddrs {
            index: 2,
            name: "eth0".to_owned(),
            link_local: ip("fe80::1"),
            // Unique-local first. Not the temporary (01), deprecated (20) or tentative (40) one.
            stable: vec![ip("fd00::53"), ip("2001:db8::1")],
        }]
    );
}

fn listening_on(addrs: &[&str]) -> Config {
    let mut cfg = Config::default();
    let udp = cfg.listen.iter().find(|l| l.proto == ListenProto::Udp);
    let udp = udp.cloned().unwrap();
    cfg.listen = addrs
        .iter()
        .map(|a| wrendns_config::Listener {
            addr: a.parse().unwrap(),
            ..udp.clone()
        })
        .collect();
    cfg
}

#[test]
fn ops_908_an_own_address_is_given_only_when_its_dns_answers_devices() {
    let links = lan_links(TABLE);
    let own = |cfg: &Config| dns_for(&cfg.dhcp.v6, &DnsReach::of(cfg), &links[0]);
    // `[access]` lets unique-local devices in and global ones not, unless it is told to.
    let mut cfg = listening_on(&["[::]:53"]);
    assert_eq!(own(&cfg), vec![ip("fd00::53")]);
    cfg.access
        .allowed_networks
        .push(Cidr::parse("2001:db8::/64").unwrap());
    assert_eq!(own(&cfg), vec![ip("fd00::53"), ip("2001:db8::1")]);
    // No IPv6 listener, or on another port or address: nothing of its own to give.
    for addrs in [&["0.0.0.0:53"][..], &["[::]:5353"], &["[fd00::1]:53"]] {
        assert_eq!(own(&listening_on(addrs)), Vec::<Ipv6Addr>::new());
    }
    assert_eq!(own(&listening_on(&["[fd00::53]:53"])), vec![ip("fd00::53")]);
    // What the administrator set is given as it is.
    let mut cfg = listening_on(&["0.0.0.0:53"]);
    cfg.dhcp.v6.dns = vec![ip("2001:db8::99")];
    assert_eq!(own(&cfg), vec![ip("2001:db8::99")]);
}

#[test]
fn clu_903_an_automatic_primary_answers_only_while_its_lease_holds() {
    assert!(may_act(true, false, 0, 100), "manual: the primary");
    assert!(may_act(true, true, 101, 100));
    assert!(!may_act(true, true, 100, 100), "the lease ended");
    assert!(!may_act(true, true, 0, 100), "no lease yet");
    for automatic in [false, true] {
        assert!(!may_act(false, automatic, 101, 100), "never a replica");
    }
}

struct Fixed(bool);

impl Role for Fixed {
    fn active(&self) -> bool {
        self.0
    }
    fn refusal(&self) -> Option<String> {
        None
    }
    fn identifiers(&self) -> Vec<Vec<u8>> {
        Vec::new()
    }
}

fn ask_with(bytes: &[u8], on_link: bool, role: &dyn Role) -> Result<Vec<u8>, &'static str> {
    let m = parse6(bytes).unwrap();
    let v6 = DhcpV6Config::default();
    let dns = [ip("fd00::53")];
    answer(&m, on_link, &OWN, &dns, &v6, role, &mut Budget::default())
}

#[test]
fn ops_908_only_a_question_for_settings_from_the_link_is_answered() {
    let question = message(11, &[(1, &[0, 3, 1]), (6, &[0, 23])]);
    let reply = parse6(&ask_with(&question, true, &Alone).unwrap()).unwrap();
    assert_eq!(reply.server_id.as_deref(), Some(&OWN[..]));
    assert!(!reply.has_ia);

    assert_eq!(ask_with(&question, false, &Alone), Err("not_multicast"));
    // Solicit, Request, Confirm, Renew, Rebind, Release, Decline, Relay-forward.
    for code in [1, 3, 4, 5, 6, 8, 9] {
        let m = message(code, &[(1, &[0, 3, 1]), (3, &[0; 12])]);
        assert_eq!(
            ask_with(&m, true, &Alone),
            Err("not_information_request"),
            "type {code}"
        );
    }
    let m = message(11, &[(3, &[0; 12])]);
    assert_eq!(ask_with(&m, true, &Alone), Err("asks_for_address"));
    let m = message(11, &[(2, &[0, 4, 9, 9])]);
    assert_eq!(ask_with(&m, true, &Alone), Err("other_server"));
}

#[test]
fn clu_903_one_node_answers_before_and_after_a_failover() {
    let question = message(11, &[(6, &[0, 23])]);
    // Node a is active, then nobody, then node b.
    for (a, b, answers) in [(true, false, 1), (false, false, 0), (false, true, 1)] {
        let sent = [Fixed(a), Fixed(b)]
            .iter()
            .filter(|r| ask_with(&question, true, *r).is_ok())
            .count();
        assert_eq!(sent, answers);
    }
    assert_eq!(ask_with(&question, true, &Fixed(false)), Err("not_active"));
}

#[test]
fn ops_908_a_question_from_outside_the_link_is_not_one() {
    let at = |from: &str, to: &str| Arrival {
        from: from.parse().unwrap(),
        to: to.parse().unwrap(),
    };
    assert!(at("[fe80::9]:546", "ff02::1:2").on_link_multicast());
    assert!(!at("[2001:db8::9]:546", "ff02::1:2").on_link_multicast());
    assert!(!at("[fe80::9]:546", "fe80::1").on_link_multicast());
}

#[test]
fn ops_908_a_flood_gets_a_bounded_number_of_answers() {
    let m = parse6(&message(11, &[(6, &[0, 23])])).unwrap();
    let mut b = Budget::default();
    let v6 = DhcpV6Config::default();
    let dns = [ip("fd00::53")];
    let sent = (0..10_000)
        .filter(|_| answer(&m, true, &OWN, &dns, &v6, &Alone, &mut b).is_ok())
        .count();
    // One second's worth, or two when the clock passed into the next second.
    assert!((200..=400).contains(&sent), "{sent}");
}

#[test]
fn ops_908_the_identifier_is_made_once_and_kept() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(stored_id(dir.path(), false).unwrap(), None);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    let id = stored_id(dir.path(), true).unwrap().unwrap();
    assert_eq!((id.len(), &id[..2]), (18, &[0u8, 4][..]));
    assert_eq!(stored_id(dir.path(), true).unwrap().unwrap(), id);
    assert_eq!(stored_id(dir.path(), false).unwrap().unwrap(), id);
    // A damaged file is reported, not replaced by a new identity.
    std::fs::write(dir.path().join(ID_FILE), "x").unwrap();
    assert!(stored_id(dir.path(), true).is_err());
}

#[test]
fn ops_908_every_member_computes_the_same_identifiers() {
    assert_eq!(member_id("c", "a"), member_id("c", "a"));
    assert_ne!(member_id("c", "a"), member_id("c", "b"));
    assert_ne!(member_id("c", "a"), member_id("d", "a"));
}

/// A member of a real cluster whose other members (`others`: eligible, witness) are not reachable.
fn member(dir: &Path, others: &[(bool, bool)], failover: &str) -> Member {
    let urls = vec!["https://127.0.0.1:18443".to_owned()];
    let mut id = wrendns_cluster::node::Identity::init(dir, "v6", urls, "site-a").unwrap();
    let mut reg = id.registry();
    for (i, (eligible, witness)) in others.iter().enumerate() {
        reg.push(wrendns_cluster::node::NodeRecord {
            node_id: format!("{i:016x}"),
            site: format!("site-{i}"),
            eligible: *eligible,
            advertise: vec![],
            joined: 0,
            witness: *witness,
            ephemeral: false,
            assertion_key: String::new(),
        });
    }
    id.save_registry(&reg).unwrap();
    id.save_failover(failover).unwrap();
    Member::new(Cluster::new(id.reload(), "1.1.0"))
}

#[test]
fn clu_903_the_survivor_answers_while_the_other_members_are_down() {
    let dir = tempfile::tempdir().unwrap();
    let m = member(dir.path(), &[(true, false), (false, true)], "manual");
    assert_eq!(m.refusal(), None, "a pair and a witness, both down");
    assert!(m.active(), "manual: the primary");
    // A switch-on is stricter: nobody can say whether those two know DHCPv6 answers.
    assert!(m.switch_on_refusal().is_some());
    assert_eq!(
        m.identifiers().len(),
        4,
        "its own twice, and the two others"
    );
}

#[test]
fn clu_903_two_voters_may_not_answer_and_no_lease_means_silence() {
    let dir = tempfile::tempdir().unwrap();
    let pair = member(dir.path(), &[(true, false)], "auto");
    assert!(pair.refusal().is_some(), "a pair without a witness");
    assert!(!pair.active(), "automatic, and no majority granted a lease");
}
