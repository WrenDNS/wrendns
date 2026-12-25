// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-908 (T52.4) - the DHCPv6 listener: off opens nothing, listening sends nothing, another
//! server is recorded, the router's flag is told apart from "unknown", and a failed bind is reported.

use std::net::UdpSocket;
use std::time::Instant;

use super::*;

const SERVER: [u8; 6] = [0, 4, 9, 9, 9, 9];

fn message(code: u8, options: &[(u16, &[u8])]) -> Vec<u8> {
    let mut b = vec![code, 1, 2, 3];
    for (c, v) in options {
        b.extend_from_slice(&c.to_be_bytes());
        b.extend_from_slice(&u16::try_from(v.len()).unwrap().to_be_bytes());
        b.extend_from_slice(v);
    }
    b
}

fn cfg(enabled: bool) -> Config {
    let mut c = Config::default();
    c.dhcp.v6.enabled = enabled;
    c
}

fn own() -> Own {
    crate::discovery::runtime::own_of(None, &Config::default())
}

/// A socket on the loopback address: IPv6, or IPv4 on a host without IPv6, so the tests run
/// everywhere (the node itself always listens on IPv6, `ops_908_the_node_listens_on_port_547`). In CI
/// a missing IPv6 is a failure: the real path must be the one that is tested there.
fn loopback() -> UdpSocket {
    UdpSocket::bind("[::1]:0").unwrap_or_else(|e| {
        assert!(
            std::env::var_os("CI").is_none(),
            "CI must run the DHCPv6 tests over IPv6: {e}"
        );
        eprintln!("no IPv6 on this host ({e}): the DHCPv6 tests use the IPv4 loopback");
        UdpSocket::bind("127.0.0.1:0").unwrap()
    })
}

/// A free port on the loopback address.
fn free_addr() -> SocketAddr {
    loopback().local_addr().unwrap()
}

#[test]
fn ops_908_the_node_listens_on_port_547() {
    assert_eq!(listen_addr().to_string(), "[::]:547");
}

fn wait(rt: &Runtime, what: &str, done: impl Fn(&Snapshot) -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !done(&rt.snap.load()) {
        assert!(Instant::now() < end, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn ops_908_off_starts_nothing_and_opens_no_socket() {
    let rt = Runtime::default();
    let addr = free_addr();
    rt.reconcile(1, &cfg(false), &own(), false, addr, |_, _| true);
    assert!(rt.slot.lock().unwrap().1.is_none());
    // The port is still free, and nothing shows in the status.
    drop(UdpSocket::bind(addr).unwrap());
    assert_eq!(rt.status(&DhcpV6Config::default(), 0), None);
}

#[test]
fn ops_908_listening_sends_nothing_and_records_another_server() {
    let rt = Runtime::default();
    let addr = free_addr();
    rt.reconcile(1, &cfg(true), &own(), false, addr, |_, _| true);
    wait(&rt, "the listener", |s| s.listening_since.is_some());
    let client = loopback();
    client
        .set_read_timeout(Some(Duration::from_millis(700)))
        .unwrap();
    for m in [
        message(1, &[(1, &[0, 3, 1]), (3, &[0; 12])]),
        message(3, &[(1, &[0, 3, 1]), (2, &SERVER)]),
        message(11, &[(6, &[0, 23])]),
        vec![1, 2],
    ] {
        client.send_to(&m, addr).unwrap();
    }
    wait(&rt, "four messages", |s| {
        s.messages.values().sum::<u64>() == 4
    });
    assert!(
        client.recv_from(&mut [0; 64]).is_err(),
        "nothing is answered"
    );

    let v6 = DhcpV6Config { enabled: true };
    let s = rt.status(&v6, 1).unwrap();
    assert_eq!(s.state, "listen_only");
    let heard: Vec<(&str, u64)> = s.messages.iter().map(|(k, n)| (k.as_str(), *n)).collect();
    let want = [
        ("information_request", 1),
        ("request", 1),
        ("solicit", 1),
        ("unreadable", 1),
    ];
    assert_eq!(heard, want);
    assert_eq!(s.servers_seen_count, 1);
    assert_eq!(s.servers_seen[0].identifier, "000409090909");
    // Level 2 and above: the count, not the identifier.
    let s = rt.status(&v6, 2).unwrap();
    assert_eq!((s.servers_seen_count, s.servers_seen.len()), (1, 0));

    // Off again: the thread ends and the port is free.
    rt.reconcile(2, &cfg(false), &own(), false, addr, |_, _| true);
    drop(UdpSocket::bind(addr).unwrap());
    // A reload that comes late does not start it again.
    rt.reconcile(1, &cfg(true), &own(), false, addr, |_, _| true);
    assert!(rt.slot.lock().unwrap().1.is_none());
}

#[test]
fn ops_908_only_a_link_local_source_on_a_lan_link_counts() {
    let lan = [(2, "eth0".to_owned())];
    let counts = |from: &str| from_lan(&from.parse().unwrap(), &lan);
    assert!(counts("[fe80::9%2]:546"));
    assert!(!counts("[fe80::9%7]:546"), "a link that is not a LAN link");
    assert!(!counts("[fe80::9]:546"), "no link named");
    for from in [
        "[2001:db8::9]:546",
        "[fd00::9%2]:546",
        "[::1]:546",
        "192.0.2.9:546",
    ] {
        assert!(!counts(from), "{from}");
    }
}

/// REQ: OPS-908 (T52.4, review) - with the check that a real build has, a message that does not come
/// from the LAN is counted, and the server it names is not recorded.
#[test]
fn ops_908_a_message_from_elsewhere_records_no_server() {
    let rt = Runtime::default();
    let addr = free_addr();
    rt.reconcile(1, &cfg(true), &own(), false, addr, from_lan);
    wait(&rt, "the listener", |s| s.listening_since.is_some());
    let names_a_server = message(3, &[(1, &[0, 3, 1]), (2, &SERVER)]);
    loopback().send_to(&names_a_server, addr).unwrap();
    wait(&rt, "the message", |s| !s.messages.is_empty());
    let s = rt.snap.load();
    assert_eq!(s.messages, BTreeMap::from([("not_local", 1)]));
    assert!(s.servers.is_empty());
    rt.stop();
}

#[test]
fn ops_908_a_failed_bind_is_reported_and_stops_cleanly() {
    let rt = Runtime::default();
    let holder = loopback();
    let addr = holder.local_addr().unwrap();
    rt.reconcile(1, &cfg(true), &own(), false, addr, |_, _| true);
    wait(&rt, "the bind error", |s| s.bind_error.is_some());
    let s = rt.status(&DhcpV6Config { enabled: true }, 0).unwrap();
    assert_eq!(s.state, "bind_failed");
    rt.stop();
    assert!(!rt.snap.load().running);
}

#[test]
fn ops_908_the_router_flag_is_never_guessed() {
    let link = |ifindex, received, managed, other_config| LinkRouterFlags {
        ifindex,
        received,
        managed,
        other_config,
    };
    let links = [
        link(2, true, false, true),
        link(3, true, true, false),
        link(4, true, false, false),
        link(5, false, false, false),
    ];
    let got = [2, 3, 4, 5, 6].map(|i| router_flag(&links, i).name());
    assert_eq!(got, ["set", "set", "not_set", "unknown", "unknown"]);
}

#[test]
fn ops_908_only_lan_links_are_joined() {
    let table = "\
00000000000000000000000000000001 01 80 10 80       lo
fe800000000000000000000000000001 02 40 20 80     eth0
20010db8000000000000000000000001 02 40 00 00     eth0
fe800000000000000000000000000002 0a 40 20 80  docker0
20010db8000000000000000000000002 03 40 00 00     eth1
not a line
";
    assert_eq!(lan_links(table), vec![(2, "eth0".to_owned())]);
}

#[test]
fn ops_908_the_list_of_servers_is_bounded_and_forgets() {
    let mut s = Snapshot::default();
    for i in 0..40u8 {
        s.note_server(vec![0, 4, i], BootMs::new(i64::from(i)));
    }
    assert_eq!(s.servers.len(), MAX_SERVERS);
    assert!(!s.servers.contains_key(&vec![0, 4, 0]));
    s.forget_old(BootMs::new(SERVER_KEEP_MS + 20));
    assert!(s.servers.values().all(|t| t.get() > 20));
}
