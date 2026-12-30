// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-908, OPS-905, CLU-004 (T52.4, T52.5, ADR-1210; `docs/design/dhcp-options-and-v6.md`
//! section 5.1) - DHCPv6: listening, and answers with DNS settings.
//!
//! With `[dhcp.v6] enabled`, an eligible node opens UDP 547 and joins the servers' multicast group on
//! its LAN interfaces. It counts what it hears, records other DHCPv6 servers (clients multicast their
//! messages with the chosen server's identifier), and reads from the kernel whether the router tells
//! devices to ask. It answers only when this node was switched on (`[node] dhcp_v6_serve`), the guard
//! of [`crate::dhcp6_answer`] passed after this start, and it is the active node; [`Listener::reply`]
//! is the only method that sends, with one caller. With DHCPv6 off no thread starts and no socket
//! opens. It runs on its own thread, and a fault here never reaches DNS.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use wrendns_config::{Config, DhcpV6Config};
use wrendns_dhcp::types::BootMs;
use wrendns_dhcp::wire6::{MAX_MESSAGE6_LEN, Message6, foreign_server, parse6};
use wrendns_net::{LinkRouterFlags, LocalAddr};
use wrendns_telemetry::prom::PromWriter;

use crate::dhcp::boot_now;
use crate::dhcp6_answer::{
    Alone, Arrival, Budget, DnsReach, GuardView, LinkAddrs, Role, answer, dns_for, lan_links,
    listen_min_ms, refusals, stored_id,
};
use crate::discovery::runtime::Own;

/// The DHCPv6 server port.
pub(crate) const SERVER_PORT: u16 = 547;
/// The DHCPv6 client port: replies go there, whatever port the question came from.
pub(crate) const CLIENT_PORT: u16 = 546;
/// All DHCP relay agents and servers, on the link.
pub(crate) const SERVERS_GROUP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
/// How often the interfaces and the router's flags are read, and a failed bind is tried again.
const REFRESH: Duration = Duration::from_secs(30);
/// How long the thread waits for a message before it looks at the clock and the stop flag.
const POLL: Duration = Duration::from_millis(500);
/// The most servers kept; the one heard longest ago makes room.
const MAX_SERVERS: usize = 32;
/// The least time between two publications of what was heard, so a flood is not copied per message.
const PUBLISH: Duration = Duration::from_millis(200);
/// The most messages read in one [`BURST_WINDOW`]; then the thread rests until the window ends.
const BURST: u32 = 200;
/// See [`BURST`]: 2,000 messages a second, ten times what may be answered.
const BURST_WINDOW: Duration = Duration::from_millis(100);
/// How long a server counts as seen after its last sign.
const SERVER_KEEP_MS: i64 = 24 * 3_600_000;

/// What the router's advertisement says, on one interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RouterFlag {
    /// The interface took no advertisement, or the kernel did not answer.
    Unknown,
    /// Devices are not told to ask for DHCPv6 settings.
    NotSet,
    /// Devices are told to ask.
    Set,
}

impl RouterFlag {
    fn name(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::NotSet => "not_set",
            Self::Set => "set",
        }
    }
}

/// The flag for `ifindex`. "Managed" counts as set: devices then ask for settings too.
fn router_flag(links: &[LinkRouterFlags], ifindex: u32) -> RouterFlag {
    match links.iter().find(|l| l.ifindex == ifindex) {
        Some(l) if l.received && (l.other_config || l.managed) => RouterFlag::Set,
        Some(l) if l.received => RouterFlag::NotSet,
        _ => RouterFlag::Unknown,
    }
}

/// Where the node listens and what it reads its interfaces from; tests use the loopback.
#[derive(Debug, Clone)]
pub(crate) struct Wire {
    addr: SocketAddr,
    interfaces: PathBuf,
    /// The loopback has no multicast and no link-local address: with this (tests only) every
    /// message counts as one from a device on the link, and the reply goes back where it came from.
    #[cfg(test)]
    loopback: bool,
    /// How long the node listens first (tests only).
    #[cfg(test)]
    listen_min_ms: i64,
}

impl Wire {
    /// UDP 547 on every interface.
    pub(crate) fn lan() -> Self {
        Self {
            addr: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, SERVER_PORT, 0, 0)),
            interfaces: PathBuf::from("/proc/net/if_inet6"),
            #[cfg(test)]
            loopback: false,
            #[cfg(test)]
            listen_min_ms: listen_min_ms(),
        }
    }

    #[cfg(test)]
    const fn is_loopback(&self) -> bool {
        self.loopback
    }

    #[cfg(not(test))]
    const fn is_loopback(&self) -> bool {
        let _ = self;
        false
    }

    #[cfg(test)]
    const fn listen_min_ms(&self) -> i64 {
        self.listen_min_ms
    }

    #[cfg(not(test))]
    fn listen_min_ms(&self) -> i64 {
        let _ = self;
        listen_min_ms()
    }

    /// [`REFRESH`], and shorter on the tests' loopback.
    const fn refresh(&self) -> Duration {
        if self.is_loopback() {
            Duration::from_secs(2)
        } else {
            REFRESH
        }
    }

    fn links(&self) -> Vec<LinkAddrs> {
        std::fs::read_to_string(&self.interfaces)
            .map(|t| lan_links(&t))
            .unwrap_or_default()
    }
}

/// REQ: OPS-908 (T52.4) - whether `from` is a device on one of the links with the indexes `lan`. A
/// DHCPv6 client sends from its link-local address (RFC 9915), and the kernel names the link such a
/// message came in on. The socket is open to every address of the host, so without this one packet
/// from outside could report another server.
fn from_lan(from: &SocketAddr, mut lan: impl Iterator<Item = u32>) -> bool {
    matches!(from, SocketAddr::V6(a) if a.ip().is_unicast_link_local()
        && lan.any(|index| index == a.scope_id()))
}

/// One message, who sent it and where it arrived.
type Heard<'a> = (&'a [u8], SocketAddr, Option<LocalAddr>);

/// The socket. [`Self::reply`] is its only method that sends.
#[derive(Debug)]
struct Listener {
    sock: std::net::UdpSocket,
    joined: BTreeSet<u32>,
}

impl Listener {
    fn bind(addr: SocketAddr) -> io::Result<Self> {
        let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        if addr.is_ipv6() {
            sock.set_only_v6(true)?;
        }
        sock.bind(&SockAddr::from(addr))?;
        sock.set_read_timeout(Some(POLL))?;
        let sock: std::net::UdpSocket = sock.into();
        wrendns_net::enable_pktinfo(&sock)?;
        Ok(Self {
            sock,
            joined: BTreeSet::new(),
        })
    }

    /// Joins the servers' group on each link that is new, and forgets links that are gone.
    fn join(&mut self, links: &[LinkAddrs]) {
        self.joined.retain(|i| links.iter().any(|l| l.index == *i));
        for LinkAddrs { index, name, .. } in links {
            if self.joined.contains(index) {
                continue;
            }
            match self.sock.join_multicast_v6(&SERVERS_GROUP, *index) {
                Ok(()) => {
                    self.joined.insert(*index);
                }
                Err(e) => {
                    tracing::debug!(interface = %name, error = %e, "DHCPv6: group not joined");
                }
            }
        }
    }

    /// The next message, who sent it and where it arrived; `None` after [`POLL`] without one.
    fn recv<'a>(&self, buf: &'a mut [u8]) -> io::Result<Option<Heard<'a>>> {
        match wrendns_net::recv_with_local(&self.sock, buf) {
            Ok((n, from, local)) => Ok(buf.get(..n).map(|b| (b, from, local))),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// Sends the answer from the address and interface in `local`.
    fn reply(&self, bytes: &[u8], to: SocketAddr, local: LocalAddr) -> io::Result<()> {
        wrendns_net::send_from(&self.sock, bytes, to, local).map(|_| ())
    }
}

/// One LAN interface as the thread sees it.
#[derive(Debug, Clone)]
struct LinkState {
    addrs: LinkAddrs,
    joined: bool,
    flag: RouterFlag,
    /// The DNS servers its devices get.
    dns: Vec<Ipv6Addr>,
}

/// What the thread has seen, published for the API and the metrics.
#[derive(Debug, Clone, Default)]
struct Snapshot {
    running: bool,
    listening_since: Option<BootMs>,
    bind_error: Option<String>,
    links: Vec<LinkState>,
    /// The guard passed since this start and the node is still switched on.
    started: bool,
    /// Why nothing is answered although the node is switched on.
    held_back: Option<String>,
    /// Whether this node is the one that answers, at the last publication.
    active: bool,
    answered: u64,
    /// Information-requests that got no answer while the node answers, by reason.
    unanswered: BTreeMap<&'static str, u64>,
    messages: BTreeMap<&'static str, u64>,
    servers: BTreeMap<Vec<u8>, BootMs>,
}

impl Snapshot {
    /// Counts one datagram and records the foreign server it names: one that is not in `known`, the
    /// identifiers of this cluster's nodes.
    fn hear(&mut self, bytes: &[u8], known: &[Vec<u8>], now: BootMs) -> Option<Message6> {
        let read = parse6(bytes).ok();
        if let Some(id) = read.as_ref().and_then(|m| foreign_server(m, known)) {
            self.note_server(id.to_vec(), now);
        }
        let kind = read.as_ref().map_or("unreadable", |m| m.msg_type.name());
        self.count(kind);
        read
    }

    fn count(&mut self, kind: &'static str) {
        let n = self.messages.entry(kind).or_insert(0);
        *n = n.saturating_add(1);
    }

    fn note_server(&mut self, id: Vec<u8>, now: BootMs) {
        if !self.servers.contains_key(&id) && self.servers.len() >= MAX_SERVERS {
            let oldest = self.servers.iter().min_by_key(|(_, t)| **t);
            if let Some(oldest) = oldest.map(|(k, _)| k.clone()) {
                self.servers.remove(&oldest);
            }
        }
        self.servers.insert(id, now);
    }

    fn forget_old(&mut self, now: BootMs) {
        self.servers.retain(|_, t| now.since(*t) < SERVER_KEEP_MS);
    }

    /// A server that turns out to be a node of this cluster (it joined after it was seen) is none.
    fn forget_known(&mut self, known: &[Vec<u8>]) {
        self.servers.retain(|id, _| !known.contains(id));
    }

    /// What the guard looks at. `level` is the privacy level: from 2 on, servers are only counted.
    fn guard_view(&self, level: u8, cluster: Option<String>, now: BootMs) -> GuardView {
        GuardView {
            listening_ms: self
                .listening_since
                .filter(|_| self.running)
                .map(|t| now.since(t)),
            servers: self
                .servers
                .keys()
                .filter(|_| level < 2)
                .map(|id| hex(id))
                .collect(),
            servers_count: self.servers.len(),
            dns: self
                .links
                .iter()
                .filter(|l| l.joined)
                .map(|l| (l.addrs.name.clone(), l.dns.clone()))
                .collect(),
            router_flags: self
                .links
                .iter()
                .map(|l| (l.addrs.name.clone(), l.flag.name()))
                .collect(),
            cluster,
            identifier: None,
        }
    }
}

/// What the running thread follows; a reload replaces it without a restart, so the listen-only time
/// goes on.
struct Params {
    v6: DhcpV6Config,
    /// This node was switched on.
    serve: bool,
    reach: DnsReach,
    role: Arc<dyn Role>,
    /// This node's identifier (`None` while a node without a cluster was never switched on), or why
    /// there is none.
    identifier: Result<Option<Vec<u8>>, String>,
    level: u8,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            v6: DhcpV6Config::default(),
            serve: false,
            reach: DnsReach::default(),
            role: Arc::new(Alone),
            identifier: Ok(None),
            level: 0,
        }
    }
}

impl Params {
    fn new(cfg: &Config, data_dir: &Path, role: Arc<dyn Role>) -> Self {
        let serve = cfg.node.dhcp_v6_serve;
        let identifier = match role.identifiers().into_iter().next() {
            Some(own) => Ok(Some(own)),
            None => stored_id(data_dir, serve).map_err(|e| e.to_string()),
        };
        Self {
            v6: cfg.dhcp.v6.clone(),
            serve,
            reach: DnsReach::of(cfg),
            role,
            identifier,
            level: cfg.telemetry.qlog.privacy_level,
        }
    }

    /// REQ: OPS-908, CLU-903 - the identifiers that are not foreign, as the cluster is now: members
    /// join and leave without a reload here.
    fn known(&self) -> Vec<Vec<u8>> {
        let mut known = self.role.identifiers();
        known.extend(self.identifier.iter().flatten().cloned());
        known
    }
}

struct Running {
    stop: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<()>,
}

/// The process's DHCPv6 listener.
pub(crate) struct Runtime {
    /// The generation applied last and the thread, when it runs.
    slot: Mutex<(u64, Option<Running>)>,
    snap: Arc<ArcSwap<Snapshot>>,
    params: Arc<ArcSwap<Params>>,
    /// Servers that answered a "Check now", until the thread takes them over.
    probed: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl std::fmt::Debug for Runtime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("dhcp6::Runtime")
    }
}

impl Default for Runtime {
    fn default() -> Self {
        Self {
            slot: Mutex::new((0, None)),
            snap: Arc::new(ArcSwap::from_pointee(Snapshot::default())),
            params: Arc::new(ArcSwap::from_pointee(Params::default())),
            probed: Arc::default(),
        }
    }
}

/// The process's single DHCPv6 runtime.
pub(crate) fn global() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(Runtime::default)
}

impl Runtime {
    /// Starts or stops the listener to match `cfg` and this node's role. `generation` is the DHCP
    /// runtime's, so a reload that comes late changes nothing.
    pub(crate) fn reconcile(
        &self,
        generation: u64,
        cfg: &Config,
        own: &Own,
        cluster_eligible: bool,
        role: Arc<dyn Role>,
        wire: &Wire,
    ) {
        let want = cfg.dhcp.v6.enabled
            && crate::dhcp::runtime::is_eligible_with_cluster(
                &cfg.dhcp,
                own.me(),
                cluster_eligible,
            );
        let mut slot = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
        if generation < slot.0 {
            return;
        }
        slot.0 = generation;
        if want {
            let data_dir = Path::new(cfg.node.data_dir.as_str());
            self.params
                .store(Arc::new(Params::new(cfg, data_dir, role)));
        }
        match (want, slot.1.is_some()) {
            (true, false) => slot.1 = self.start(wire.clone()),
            (false, true) => self.halt(slot.1.take()),
            _ => {}
        }
    }

    fn start(&self, wire: Wire) -> Option<Running> {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let mut worker = self.worker(wire);
        let spawned = std::thread::Builder::new()
            .name("wrendns-dhcp6".to_owned())
            .spawn(move || {
                // REQ: CLU-004 - as the DHCPv4 thread: it runs only when a core is free, so a flood
                // of messages never takes a DNS worker's turn.
                wrendns_net::background_thread();
                worker.run(&flag);
            });
        match spawned {
            Ok(thread) => Some(Running { stop, thread }),
            Err(e) => {
                tracing::error!(error = %e, "the DHCPv6 thread did not start; DNS is not affected");
                None
            }
        }
    }

    /// The thread's state at its start.
    fn worker(&self, wire: Wire) -> Worker {
        Worker {
            wire,
            out: Arc::clone(&self.snap),
            params: Arc::clone(&self.params),
            probed: Arc::clone(&self.probed),
            listener: None,
            known: Vec::new(),
            s: Snapshot {
                running: true,
                ..Snapshot::default()
            },
            budget: Budget::default(),
            burst: None,
        }
    }

    fn halt(&self, running: Option<Running>) {
        if let Some(r) = running {
            r.stop.store(true, Ordering::Release);
            let _ = r.thread.join();
        }
        self.snap.store(Arc::new(Snapshot::default()));
        self.lock_probed().clear();
    }

    fn lock_probed(&self) -> std::sync::MutexGuard<'_, Vec<Vec<u8>>> {
        self.probed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// REQ: OPS-908, API-902 (T52.5) - what the guarded switch-on judges, with `cfg` as it would be.
    pub(crate) fn guard(&self, cfg: &Config) -> GuardView {
        let p = self.params.load();
        let mut s = {
            // The list first, and held while the snapshot is read: the thread publishes what it takes
            // from the list before it lets go of it, so a server is always in one of the two (#544).
            let probed = self.lock_probed();
            let mut s = Snapshot::clone(&self.snap.load());
            for id in probed.iter() {
                s.note_server(id.clone(), boot_now());
            }
            s
        };
        for l in &mut s.links {
            l.dns = dns_for(&cfg.dhcp.v6, &DnsReach::of(cfg), &l.addrs);
        }
        s.forget_known(&p.known());
        let level = cfg.telemetry.qlog.privacy_level;
        s.guard_view(level, p.role.switch_on_refusal(), boot_now())
    }

    /// REQ: OPS-908, OPS-905 (T52.5, ADR-1210) - "Check now": one Information-request on each
    /// interface that the node listens on. Returns the identifiers of the servers outside this
    /// cluster that answered. It takes the proof of an administrator's press, so nothing else can
    /// call it, and blocks for two seconds.
    pub(crate) fn check(
        &self,
        press: crate::dhcp::probe::AdminPress,
    ) -> Result<Vec<String>, String> {
        let s = self.snap.load();
        if s.listening_since.is_none() {
            return Err("this node is not listening for DHCPv6".to_owned());
        }
        let links: Vec<LinkAddrs> = s
            .links
            .iter()
            .filter(|l| l.joined)
            .map(|l| l.addrs.clone())
            .collect();
        let p = self.params.load();
        let found = crate::dhcp6_probe::run(press, &links, &p.known())?;
        self.lock_probed().extend(found.iter().cloned());
        Ok(found.iter().map(|id| hex(id)).collect())
    }

    /// Stops the listener (shutdown).
    pub(crate) fn stop(&self) {
        let mut slot = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
        let running = slot.1.take();
        self.halt(running);
    }

    /// The `v6` part of `GET /api/v1/dhcp/status`; `None` with `[dhcp.v6]` at its defaults.
    ///
    /// REQ: OPS-908 (T52.4) - a server's identifier often holds its MAC, so privacy level 2 and above
    /// gives the count only, as for the other rows of a device.
    pub(crate) fn status(
        &self,
        v6: &DhcpV6Config,
        level: u8,
    ) -> Option<wrendns_api::dhcp_api::DhcpV6Status> {
        use wrendns_api::dhcp_api::{DhcpV6Link, DhcpV6Server, DhcpV6Status};
        if v6.is_default() {
            return None;
        }
        let s = self.snap.load();
        let now = boot_now();
        let state = match (s.running, s.listening_since) {
            (true, Some(_)) if s.started && s.held_back.is_none() && s.active => "answering",
            (true, Some(_)) if s.started && s.held_back.is_none() => "standby",
            (true, Some(_)) => "listen_only",
            (true, None) => "bind_failed",
            (false, _) => "off",
        };
        let ago = |t: BootMs| u64::try_from(now.since(t).max(0) / 1000).unwrap_or(0);
        Some(DhcpV6Status {
            enabled: v6.enabled,
            state: state.to_owned(),
            serve: s.running && self.params.load().serve,
            held_back: s.held_back.clone(),
            answered: s.answered,
            unanswered: s
                .unanswered
                .iter()
                .map(|(k, n)| ((*k).to_owned(), *n))
                .collect(),
            listen_only_secs: s.listening_since.map(ago),
            bind_error: s.bind_error.clone(),
            links: s
                .links
                .iter()
                .map(|l| DhcpV6Link {
                    name: l.addrs.name.clone(),
                    listening: l.joined,
                    router_flag: l.flag.name().to_owned(),
                    dns: l.dns.iter().map(ToString::to_string).collect(),
                })
                .collect(),
            messages: s
                .messages
                .iter()
                .map(|(k, n)| ((*k).to_owned(), *n))
                .collect(),
            servers_seen_count: s.servers.len(),
            servers_seen: s
                .servers
                .iter()
                .filter(|_| level < 2)
                .map(|(id, t)| DhcpV6Server {
                    identifier: hex(id),
                    last_seen_secs_ago: ago(*t),
                })
                .collect(),
        })
    }
}

pub(crate) fn hex(id: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(id.len().saturating_mul(2));
    for b in id {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// The thread's state.
struct Worker {
    wire: Wire,
    out: Arc<ArcSwap<Snapshot>>,
    params: Arc<ArcSwap<Params>>,
    probed: Arc<Mutex<Vec<Vec<u8>>>>,
    listener: Option<Listener>,
    /// [`Params::known`], read again with the interfaces.
    known: Vec<Vec<u8>>,
    s: Snapshot,
    budget: Budget,
    /// When the current [`BURST_WINDOW`] began and how many messages were read in it.
    burst: Option<(Instant, u32)>,
}

impl Worker {
    /// Binds, listens, answers when the node may, and tries again later when the bind fails.
    fn run(&mut self, stop: &AtomicBool) {
        let mut buf = vec![0u8; MAX_MESSAGE6_LEN + 1];
        let mut refreshed: Option<Instant> = None;
        let mut published: Option<Instant> = None;
        let mut followed: Option<Arc<Params>> = None;
        let mut cluster: Option<String> = None;
        while !stop.load(Ordering::Acquire) {
            let p = self.params.load_full();
            let new = !followed.as_ref().is_some_and(|f| Arc::ptr_eq(f, &p));
            if new || refreshed.is_none_or(|t| t.elapsed() >= self.wire.refresh()) {
                refreshed = Some(Instant::now());
                followed = Some(Arc::clone(&p));
                p.role.refresh();
                cluster = p.role.refusal();
                self.known = p.known();
                self.refresh(&p);
                published = None;
            }
            // REQ: CLU-004 - not per message: the guard reads the whole list of servers, and a flood must
            // not make this thread take the DNS workers' time. New settings are judged at once (the
            // refresh above clears `published`), and `answer` asks for the active node every time.
            if published.is_none_or(|t| t.elapsed() >= PUBLISH) {
                published = Some(Instant::now());
                self.take_probed();
                self.judge(&p, cluster.as_ref());
                self.publish(&p);
            }
            if self.step(&p, &mut buf) {
                self.rest();
            }
        }
    }

    fn publish(&mut self, p: &Params) {
        self.s.active = p.role.active();
        self.out.store(Arc::new(self.s.clone()));
    }

    /// Takes over what a "Check now" found, and publishes it before the runtime forgets it.
    /// [`Runtime::guard`] relies on that order, under the lock.
    fn take_probed(&mut self) {
        let mut probed = self.probed.lock().unwrap_or_else(PoisonError::into_inner);
        if !probed.is_empty() {
            for id in probed.iter() {
                self.s.note_server(id.clone(), boot_now());
            }
            self.out.store(Arc::new(self.s.clone()));
            probed.clear();
        }
    }

    /// Reads the interfaces, and binds when there is no socket.
    fn refresh(&mut self, p: &Params) {
        let addr = self.wire.addr;
        if self.listener.is_none() {
            match Listener::bind(addr) {
                Ok(l) => {
                    self.listener = Some(l);
                    self.s.bind_error = None;
                    self.s.listening_since = Some(boot_now());
                    tracing::info!(%addr, "DHCPv6: listening only, nothing is answered");
                }
                Err(e) => {
                    let text = e.to_string();
                    if self.s.bind_error.as_ref() != Some(&text) {
                        tracing::warn!(%addr, error = %e, "DHCPv6 cannot listen; DNS and DHCPv4 are not affected");
                    }
                    self.s.bind_error = Some(text);
                }
            }
        }
        let links = self.wire.links();
        let flags = wrendns_net::router_flags().unwrap_or_default();
        if let Some(l) = &mut self.listener {
            l.join(&links);
        }
        let joined = self.listener.as_ref().map(|l| &l.joined);
        self.s.links = links
            .into_iter()
            .map(|addrs| LinkState {
                joined: self.wire.is_loopback() || joined.is_some_and(|j| j.contains(&addrs.index)),
                flag: router_flag(&flags, addrs.index),
                dns: dns_for(&p.v6, &p.reach, &addrs),
                addrs,
            })
            .collect();
        self.s.forget_old(boot_now());
        self.s.forget_known(&self.known);
    }

    /// REQ: OPS-908, OPS-905 - applies the guard. Every start begins with listen-only, whatever the
    /// switch says, and switching off and on begins again.
    fn judge(&mut self, p: &Params, cluster: Option<&String>) {
        if !p.serve {
            if self.s.started {
                tracing::info!("DHCPv6: switched off, listening only");
            }
            self.s.started = false;
            self.s.held_back = None;
            return;
        }
        let mut view = self.s.guard_view(p.level, cluster.cloned(), boot_now());
        view.identifier = p.identifier.as_ref().err().cloned();
        let why = refusals(&view, self.wire.listen_min_ms(), self.s.started);
        if why.is_empty() {
            if !self.s.started {
                tracing::info!("DHCPv6: the checks passed, the active node answers");
            }
            self.s.started = true;
            self.s.held_back = None;
        } else {
            let text: Vec<String> = why.iter().map(ToString::to_string).collect();
            self.s.held_back = Some(text.join("; "));
        }
    }

    /// REQ: CLU-004 - under a flood the thread leaves the rest to the kernel, which drops what does not
    /// fit the socket's buffer. Reading every message to answer a few kept a core half busy, and a DNS
    /// worker that wakes there waits until the kernel has taken this thread off it, although it has the
    /// lowest priority. A network's own devices stay far below the limit.
    fn rest(&mut self) {
        let (start, read) = self
            .burst
            .filter(|(start, _)| start.elapsed() < BURST_WINDOW)
            .unwrap_or_else(|| (Instant::now(), 0));
        let read = read.saturating_add(1);
        self.burst = Some((start, read));
        if read >= BURST {
            std::thread::sleep(BURST_WINDOW.saturating_sub(start.elapsed()));
            self.burst = None;
        }
    }

    /// Waits for one message, counts it, and answers it when this node may. Whether one came.
    fn step(&mut self, p: &Params, buf: &mut [u8]) -> bool {
        let Some(listener) = &self.listener else {
            std::thread::sleep(POLL);
            return false;
        };
        let (bytes, from, local) = match listener.recv(buf) {
            Ok(Some(m)) => m,
            Ok(None) => return false,
            // A socket error: wait, so the loop never spins.
            Err(_) => {
                std::thread::sleep(POLL);
                return false;
            }
        };
        let mut lan = self.s.links.iter().map(|l| l.addrs.index);
        if !self.wire.is_loopback() && !from_lan(&from, &mut lan) {
            self.s.count("not_local");
            return true;
        }
        let Some(m) = self.s.hear(bytes, &self.known, boot_now()) else {
            return true;
        };
        if !self.s.started || self.s.held_back.is_some() {
            return true;
        }
        let (Ok(Some(own)), Some(local)) = (&p.identifier, local) else {
            return true;
        };
        let link = self
            .s
            .links
            .iter()
            .find(|l| l.joined && l.addrs.index == local.ifindex);
        let arrival = Arrival { from, to: local.ip };
        let asked = self.wire.is_loopback() || arrival.on_link_multicast();
        let dns = link.map(|l| l.dns.as_slice()).unwrap_or_default();
        let done =
            answer(&m, asked, own, dns, &p.v6, &*p.role, &mut self.budget).and_then(|reply| {
                let (to, local) = self.route(from, local, link).ok_or("not_sent")?;
                listener.reply(&reply, to, local).map_err(|e| {
                    tracing::debug!(error = %e, "DHCPv6: answer not sent");
                    "not_sent"
                })
            });
        match done {
            Ok(()) => self.s.answered = self.s.answered.saturating_add(1),
            Err(why) => {
                let n = self.s.unanswered.entry(why).or_insert(0);
                *n = n.saturating_add(1);
            }
        }
        true
    }

    /// Where the reply goes and from which address: to the device's client port, from this node's
    /// link-local address on the interface that the message came in on.
    fn route(
        &self,
        from: SocketAddr,
        local: LocalAddr,
        link: Option<&LinkState>,
    ) -> Option<(SocketAddr, LocalAddr)> {
        if self.wire.is_loopback() {
            return Some((from, local));
        }
        let IpAddr::V6(device) = from.ip() else {
            return None;
        };
        let link = link?;
        Some((
            SocketAddr::V6(SocketAddrV6::new(device, CLIENT_PORT, 0, local.ifindex)),
            LocalAddr {
                ip: IpAddr::V6(link.addrs.link_local),
                ifindex: local.ifindex,
            },
        ))
    }
}

/// The DHCPv6 metrics; none while nothing runs.
pub(crate) fn render_metrics(w: &mut PromWriter) {
    let s = global().snap.load();
    if !s.running {
        return;
    }
    w.family(
        "wrendns_dhcp6_listening",
        "gauge",
        "1 while the node listens for DHCPv6 messages, 0 when port 547 could not be opened.",
    );
    w.sample(
        "wrendns_dhcp6_listening",
        &[],
        u64::from(s.listening_since.is_some()),
    );
    w.family(
        "wrendns_dhcp6_other_server_seen",
        "gauge",
        "Other DHCPv6 servers that devices named in the last 24 hours.",
    );
    w.sample("wrendns_dhcp6_other_server_seen", &[], s.servers.len());
    w.family(
        "wrendns_dhcp6_messages_total",
        "counter",
        "DHCPv6 messages heard since the listener started, by type.",
    );
    for (kind, n) in &s.messages {
        w.sample("wrendns_dhcp6_messages_total", &[("type", kind)], *n);
    }
    w.family(
        "wrendns_dhcp6_held_back",
        "gauge",
        "1 while this node is switched on for DHCPv6 answers and its checks hold it back.",
    );
    w.sample(
        "wrendns_dhcp6_held_back",
        &[],
        u64::from(s.held_back.is_some()),
    );
    w.family(
        "wrendns_dhcp6_answers_total",
        "counter",
        "DHCPv6 answers sent since the listener started.",
    );
    w.sample("wrendns_dhcp6_answers_total", &[], s.answered);
    w.family(
        "wrendns_dhcp6_unanswered_total",
        "counter",
        "DHCPv6 messages that got no answer while this node answers, by reason.",
    );
    for (why, n) in &s.unanswered {
        w.sample("wrendns_dhcp6_unanswered_total", &[("reason", why)], *n);
    }
}

#[cfg(test)]
#[path = "dhcp6_tests.rs"]
pub(crate) mod tests;
