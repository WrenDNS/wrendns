// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-908 (T52.4) - the DHCPv6 listener: off opens nothing, listening sends nothing, another
//! server is recorded, the router's flag is told apart from "unknown", and a failed bind is reported.

use std::net::UdpSocket;
use std::time::Instant;

use super::*;

const SERVER: [u8; 6] = [0, 4, 9, 9, 9, 9];

pub(crate) fn message(code: u8, options: &[(u16, &[u8])]) -> Vec<u8> {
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

fn alone() -> Arc<dyn Role> {
    Arc::new(Alone)
}

/// The loopback without interfaces; the node listens for 10 minutes first.
fn wire(addr: SocketAddr) -> Wire {
    Wire {
        addr,
        interfaces: PathBuf::from("/nonexistent"),
        loopback: true,
        listen_min_ms: 600_000,
    }
}

/// A socket on the loopback address: IPv6, or IPv4 on a host without IPv6, so the tests run
/// everywhere (the node itself always listens on IPv6, `ops_908_the_node_listens_on_port_547`). In CI
/// a missing IPv6 is a failure: the real path must be the one that is tested there.
pub(crate) fn loopback() -> UdpSocket {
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
    crate::test_ports::udp(loopback().local_addr().unwrap().ip())
}

#[test]
fn ops_908_the_node_listens_on_port_547() {
    let w = Wire::lan();
    assert_eq!(w.addr.to_string(), "[::]:547");
    assert_eq!(w.interfaces, PathBuf::from("/proc/net/if_inet6"));
    assert!(!w.is_loopback());
    assert_eq!(w.listen_min_ms(), 600_000);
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
    rt.reconcile(1, &cfg(false), &own(), false, alone(), &wire(addr));
    assert!(rt.slot.lock().unwrap().1.is_none());
    // The port is still free, and nothing shows in the status.
    drop(UdpSocket::bind(addr).unwrap());
    assert_eq!(rt.status(&DhcpV6Config::default(), 0), None);
}

#[test]
fn ops_908_listening_sends_nothing_and_records_another_server() {
    let rt = Runtime::default();
    let addr = free_addr();
    rt.reconcile(1, &cfg(true), &own(), false, alone(), &wire(addr));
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

    let v6 = cfg(true).dhcp.v6;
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
    rt.reconcile(2, &cfg(false), &own(), false, alone(), &wire(addr));
    drop(UdpSocket::bind(addr).unwrap());
    // A reload that comes late does not start it again.
    rt.reconcile(1, &cfg(true), &own(), false, alone(), &wire(addr));
    assert!(rt.slot.lock().unwrap().1.is_none());
}

#[test]
fn ops_908_only_a_link_local_source_on_a_lan_link_counts() {
    let counts = |from: &str| from_lan(&from.parse().unwrap(), [2].into_iter());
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
/// from the LAN is counted, the server it names is not recorded, and a question gets no answer.
#[test]
fn ops_908_a_message_from_elsewhere_records_no_server_and_gets_no_answer() {
    let mut n = Node::new(0);
    n.wire.loopback = false;
    n.apply();
    let names_a_server = message(3, &[(1, &[0, 3, 1]), (2, &SERVER)]);
    assert!(n.ask(&names_a_server).is_none());
    assert!(n.ask(&message(11, &QUESTION)).is_none());
    wait(&n.rt, "the messages", |s| !s.messages.is_empty());
    let s = n.rt.snap.load();
    assert_eq!(s.messages, BTreeMap::from([("not_local", 2)]));
    assert!(s.servers.is_empty());
    assert_eq!(s.answered, 0);
    n.rt.stop();
}

#[test]
fn ops_908_a_failed_bind_is_reported_and_stops_cleanly() {
    let rt = Runtime::default();
    let holder = loopback();
    let addr = holder.local_addr().unwrap();
    rt.reconcile(1, &cfg(true), &own(), false, alone(), &wire(addr));
    wait(&rt, "the bind error", |s| s.bind_error.is_some());
    let s = rt.status(&cfg(true).dhcp.v6, 0).unwrap();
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

/// A node whose loopback has a unique-local address, switched on, that need not listen first.
struct Node {
    rt: Runtime,
    dir: tempfile::TempDir,
    cfg: Config,
    wire: Wire,
    role: Arc<Switch>,
    generation: u64,
}

/// The active node or not, and the members' identifiers, as the test says.
#[derive(Default)]
struct Switch(AtomicBool, Mutex<Vec<Vec<u8>>>);

impl Role for Switch {
    fn active(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
    fn refusal(&self) -> Option<String> {
        None
    }
    fn identifiers(&self) -> Vec<Vec<u8>> {
        self.1.lock().unwrap().clone()
    }
}

const QUESTION: [(u16, &[u8]); 2] = [(1, &[0, 3, 1]), (6, &[0, 23, 0, 24])];

impl Node {
    fn new(listen_min_ms: i64) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let table = dir.path().join("if_inet6");
        std::fs::write(
            &table,
            "fe800000000000000000000000000001 01 40 20 80 lan0\n\
             fd000000000000000000000000000053 01 40 00 80 lan0\n",
        )
        .unwrap();
        let mut cfg = cfg(true);
        cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
        cfg.node.dhcp_v6_serve = true;
        cfg.dhcp.v6.dns = vec!["fd00::53".parse().unwrap()];
        cfg.dhcp.v6.search = vec!["home.arpa".into()];
        let role = Arc::new(Switch::default());
        role.0.store(true, Ordering::Release);
        Self {
            rt: Runtime::default(),
            dir,
            cfg,
            wire: Wire {
                interfaces: table,
                listen_min_ms,
                ..wire(free_addr())
            },
            role,
            generation: 0,
        }
    }

    fn apply(&mut self) {
        self.generation += 1;
        let role = Arc::clone(&self.role) as Arc<dyn Role>;
        self.rt
            .reconcile(self.generation, &self.cfg, &own(), false, role, &self.wire);
        wait(&self.rt, "the listener", |s| s.listening_since.is_some());
    }

    /// Sends `m` and returns the answer, or `None` after a silence of 0.7 s.
    fn ask(&self, m: &[u8]) -> Option<Message6> {
        self.ask_for(m, Duration::from_millis(700))
    }

    /// Sends `m`, which is answered. The thread runs only when a core is free, so on a busy machine
    /// an answer can take longer than the silence that [`Self::ask`] waits for.
    fn answer(&self, m: &[u8]) -> Message6 {
        self.ask_for(m, Duration::from_secs(10)).expect("an answer")
    }

    fn ask_for(&self, m: &[u8], limit: Duration) -> Option<Message6> {
        let client = loopback();
        client.set_read_timeout(Some(limit)).unwrap();
        client.send_to(m, self.wire.addr).unwrap();
        let mut buf = [0; 1500];
        let (n, from) = client.recv_from(&mut buf).ok()?;
        assert_eq!(from, self.wire.addr);
        Some(parse6(&buf[..n]).unwrap())
    }

    fn state(&self) -> (String, Option<String>) {
        let s = self.rt.status(&self.cfg.dhcp.v6, 0).unwrap();
        (s.state, s.held_back)
    }
}

#[test]
fn ops_908_a_node_that_was_switched_on_answers_with_settings_only() {
    let mut n = Node::new(0);
    n.apply();
    wait(&n.rt, "the checks", |s| s.started);
    let reply = n.answer(&message(11, &QUESTION));
    assert_eq!(reply.msg_type.name(), "reply");
    assert_eq!(reply.xid, [1, 2, 3]);
    assert_eq!(reply.client_id.as_deref(), Some(&[0, 3, 1][..]));
    assert!(!reply.has_ia);
    // The identifier is the one kept in the data directory.
    let kept = stored_id(n.dir.path(), false).unwrap();
    assert_eq!(reply.server_id, kept);

    // A device that wants an address gets silence, and it is counted.
    let solicit = message(1, &[(1, &[0, 3, 1]), (3, &[0; 12])]);
    assert!(n.ask(&solicit).is_none());
    wait(&n.rt, "the counts", |s| {
        s.answered == 1 && s.unanswered.get("not_information_request") == Some(&1)
    });
    assert_eq!(n.state(), ("answering".to_owned(), None));

    // Its own identifier in a message is not another server.
    let own = kept.unwrap();
    n.answer(&message(11, &[(2, &own), (6, &[0, 23])]));
    assert!(n.rt.snap.load().servers.is_empty());

    // Switched off: silence at once, and it goes on listening.
    n.cfg.node.dhcp_v6_serve = false;
    n.apply();
    wait(&n.rt, "the switch", |s| !s.started);
    assert!(n.ask(&message(11, &QUESTION)).is_none());
    assert_eq!(n.state().0, "listen_only");
    n.rt.stop();
}

#[test]
fn ops_908_every_start_listens_first_whatever_the_switch_says() {
    let mut n = Node::new(600_000);
    n.apply();
    wait(&n.rt, "the checks", |s| s.held_back.is_some());
    assert!(n.ask(&message(11, &QUESTION)).is_none());
    let (state, why) = n.state();
    assert_eq!(state, "listen_only");
    assert!(why.unwrap().contains("10 minutes"));
    n.rt.stop();
}

#[test]
fn ops_908_another_server_holds_the_answers_back() {
    let mut n = Node::new(0);
    n.cfg.node.dhcp_v6_serve = false;
    n.apply();
    assert!(
        n.ask(&message(3, &[(1, &[0, 3, 1]), (2, &SERVER)]))
            .is_none()
    );
    wait(&n.rt, "the server", |s| s.servers.len() == 1);
    n.cfg.node.dhcp_v6_serve = true;
    n.apply();
    wait(&n.rt, "the checks", |s| s.held_back.is_some());
    assert!(n.ask(&message(11, &QUESTION)).is_none());
    assert!(n.state().1.unwrap().contains("another DHCPv6 server"));
    n.rt.stop();
}

#[test]
fn ops_908_a_server_found_by_check_now_reaches_the_guard_and_the_thread() {
    let mut n = Node::new(0);
    n.cfg.node.dhcp_v6_serve = false;
    n.apply();
    assert_eq!(n.rt.guard(&n.cfg).servers_count, 0);
    n.rt.lock_probed().push(SERVER.to_vec());
    // At once, whether or not the thread took it over yet.
    for _ in 0..50 {
        assert_eq!(n.rt.guard(&n.cfg).servers_count, 1);
        std::thread::sleep(Duration::from_millis(20));
    }
    wait(&n.rt, "the thread", |s| s.servers.len() == 1);
    assert!(n.rt.lock_probed().is_empty());
    assert_eq!(n.rt.guard(&n.cfg).servers_count, 1);
    n.rt.stop();
}

/// REQ: OPS-908 (#544) - the guard sees a probed server also while the thread takes it over.
#[test]
fn ops_908_the_guard_never_misses_a_server_that_changes_hands() {
    let rt = Runtime::default();
    let cfg = cfg(true);
    let mut worker = rt.worker(wire(free_addr()));
    let start = std::sync::Barrier::new(2);
    let missed = std::thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..5_000 {
                worker.s.servers.clear();
                rt.snap.store(Arc::default());
                rt.lock_probed().push(SERVER.to_vec());
                start.wait();
                worker.take_probed();
                start.wait();
            }
        });
        let mut missed = 0;
        for _ in 0..5_000 {
            start.wait();
            missed += usize::from(rt.guard(&cfg).servers_count != 1);
            start.wait();
        }
        missed
    });
    assert_eq!(missed, 0, "of 5000 hand-overs");
}

#[test]
fn clu_903_a_standby_is_silent_and_answers_after_the_failover() {
    let mut n = Node::new(0);
    n.role.0.store(false, Ordering::Release);
    n.apply();
    wait(&n.rt, "the checks", |s| s.started);
    assert!(n.ask(&message(11, &QUESTION)).is_none());
    assert_eq!(n.state().0, "standby");
    n.role.0.store(true, Ordering::Release);
    n.answer(&message(11, &QUESTION));
    n.role.0.store(false, Ordering::Release);
    assert!(n.ask(&message(11, &QUESTION)).is_none());
    n.rt.stop();
}

/// REQ: OPS-908, CLU-903 (T52.5, review) - a member can join without a reload on this node.
#[test]
fn clu_903_a_member_that_joins_later_is_not_a_foreign_server() {
    let own_id = vec![0, 4, 1, 1];
    let mut n = Node::new(0);
    n.cfg.node.dhcp_v6_serve = false;
    n.role.1.lock().unwrap().push(own_id.clone());
    n.apply();
    let names_it = message(3, &[(1, &[0, 3, 1]), (2, &SERVER)]);
    assert!(n.ask(&names_it).is_none());
    wait(&n.rt, "the server", |s| s.servers.len() == 1);
    assert_eq!(n.rt.guard(&n.cfg).servers_count, 1);

    // It joins. The guard and "Check now" know it at once, without a reload.
    n.role.1.lock().unwrap().push(SERVER.to_vec());
    assert_eq!(n.rt.guard(&n.cfg).servers_count, 0);
    let known = n.rt.params.load().known();
    assert!(known.contains(&SERVER.to_vec()) && known.contains(&own_id));
    let reply = message(7, &[(2, &SERVER)]);
    assert_eq!(
        crate::dhcp6_probe::answered_by(&reply, [1, 2, 3], &known),
        None
    );

    // The listener learns it at its next refresh: the entry goes, and it is not recorded again.
    wait(&n.rt, "the refresh", |s| s.servers.is_empty());
    assert!(n.ask(&names_it).is_none());
    wait(&n.rt, "the second message", |s| {
        s.messages.get("request") == Some(&2)
    });
    assert!(n.rt.snap.load().servers.is_empty());
    n.rt.stop();
}

#[test]
fn ops_908_a_reload_does_not_begin_the_listening_time_again() {
    let mut n = Node::new(0);
    n.apply();
    let since = n.rt.snap.load().listening_since;
    n.cfg.dhcp.v6.refresh_secs = 600;
    n.apply();
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(n.rt.snap.load().listening_since, since);
    n.rt.stop();
}

#[test]
fn ops_908_check_now_needs_a_listener() {
    let press = crate::dhcp::probe::AdminPress::for_tests();
    assert!(Runtime::default().check(press).is_err());
}

/// REQ: CLU-004, OPS-908 - the listener never competes with a DNS worker for a core.
#[cfg(target_os = "linux")]
#[test]
fn clu_004_the_dhcpv6_thread_runs_only_when_a_core_is_free() {
    /// `SCHED_IDLE`, field 41 of `/proc/<pid>/task/<tid>/stat`.
    const IDLE: &str = "5";
    let rt = Runtime::default();
    rt.reconcile(1, &cfg(true), &own(), false, alone(), &wire(free_addr()));
    wait(&rt, "the listener", |s| s.listening_since.is_some());
    // Other tests run their own listeners at the same time; one that is idle is enough, because
    // without the call none is.
    let idle = std::fs::read_dir("/proc/self/task").unwrap().any(|t| {
        let stat = std::fs::read_to_string(t.unwrap().path().join("stat")).unwrap_or_default();
        // The fields after the name in brackets begin with field 3.
        stat.contains("(wrendns-dhcp6)")
            && stat
                .rsplit(')')
                .next()
                .and_then(|rest| rest.split_whitespace().nth(41 - 3))
                == Some(IDLE)
    });
    rt.stop();
    assert!(idle);
}

/// REQ: CLU-004, OPS-908 - a flood is not read message by message, and a device is answered again
/// right after it.
#[test]
fn clu_004_a_flood_does_not_keep_the_dhcpv6_thread_busy() {
    let mut n = Node::new(0);
    n.apply();
    wait(&n.rt, "the checks", |s| s.started);
    let flood = loopback();
    let solicit = message(1, &[(1, &[0, 3, 1])]);
    let start = Instant::now();
    let mut sent = 0u64;
    while start.elapsed() < Duration::from_millis(1500) {
        if flood.send_to(&solicit, n.wire.addr).is_ok() {
            sent += 1;
        }
    }
    let windows = u64::try_from(start.elapsed().as_millis() / BURST_WINDOW.as_millis()).unwrap();
    let read: u64 = n.rt.snap.load().messages.values().sum();
    let most = (windows + 2) * u64::from(BURST);
    assert!(sent > 2 * most, "the flood was too slow to tell: {sent}");
    assert!(
        read > 0 && read <= most,
        "{read} of {sent} read, at most {most}"
    );
    let answered = (0..5).any(|_| n.ask(&message(11, &QUESTION)).is_some());
    n.rt.stop();
    assert!(answered);
}
