// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-908, OPS-905, CLU-004 (T52.4, ADR-1210; `docs/design/dhcp-options-and-v6.md` section 5.1)
//! - DHCPv6, listen-only.
//!
//! With `[dhcp.v6] enabled`, an eligible node opens UDP 547 and joins the servers' multicast group on
//! its LAN interfaces. It answers nothing: [`Listener`] has no method that sends. It counts what it
//! hears, records other DHCPv6 servers (clients multicast their messages with the chosen server's
//! identifier), and reads from the kernel whether the router tells devices to ask. With it off no
//! thread starts and no socket opens. It runs on its own thread, and a fault here never reaches DNS.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use arc_swap::ArcSwap;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use wrendns_config::{Config, DhcpV6Config};
use wrendns_dhcp::types::BootMs;
use wrendns_dhcp::wire6::{MAX_MESSAGE6_LEN, foreign_server, parse6};
use wrendns_net::LinkRouterFlags;
use wrendns_telemetry::prom::PromWriter;

use crate::dhcp::boot_now;
use crate::discovery::runtime::Own;

/// The DHCPv6 server port.
const SERVER_PORT: u16 = 547;
/// All DHCP relay agents and servers, on the link.
const SERVERS_GROUP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
/// How often the interfaces and the router's flags are read, and a failed bind is tried again.
const REFRESH: Duration = Duration::from_secs(30);
/// How long the thread waits for a message before it looks at the clock and the stop flag.
const POLL: Duration = Duration::from_millis(500);
/// The most servers kept; the one heard longest ago makes room.
const MAX_SERVERS: usize = 32;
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

/// An interface with a link-local address: `(index, name)`.
pub(crate) type Link = (u32, String);

/// The LAN interfaces in `/proc/net/if_inet6`: those with a link-local address, without container
/// and overlay ones. A line that does not read is skipped.
fn lan_links(table: &str) -> Vec<Link> {
    let mut out: BTreeSet<Link> = BTreeSet::new();
    for line in table.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let [addr, index, _prefix, scope, _flags, name] = f.as_slice() else {
            continue;
        };
        let link_local = *scope == "20" && addr.starts_with("fe8");
        if let Ok(index) = u32::from_str_radix(index, 16)
            && link_local
            && !crate::discovery::sources::is_container_or_overlay(name)
        {
            out.insert((index, (*name).to_owned()));
        }
    }
    out.into_iter().collect()
}

/// Which messages count: those that `true` is returned for. Tests, which have only the loopback, pass
/// their own; a real build has [`from_lan`] alone.
pub(crate) type Accept = fn(&SocketAddr, &[Link]) -> bool;

/// REQ: OPS-908 (T52.4) - whether `from` is a device on one of the LAN links. A DHCPv6 client sends
/// from its link-local address (RFC 9915), and the kernel names the link such a message came in on.
/// The socket is open to every address of the host, so without this one packet from outside could
/// report another server.
pub(crate) fn from_lan(from: &SocketAddr, lan: &[Link]) -> bool {
    matches!(from, SocketAddr::V6(a) if a.ip().is_unicast_link_local()
        && lan.iter().any(|(index, _)| *index == a.scope_id()))
}

/// The receive-only socket. It has no method that sends, as `dhcp::socket::ListenSocket`.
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
        Ok(Self {
            sock: sock.into(),
            joined: BTreeSet::new(),
        })
    }

    /// Joins the servers' group on each link that is new, and forgets links that are gone.
    fn join(&mut self, links: &[Link]) {
        self.joined.retain(|i| links.iter().any(|(k, _)| k == i));
        for (index, name) in links {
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

    /// The next message and who sent it; `None` after [`POLL`] without one.
    fn recv<'a>(&self, buf: &'a mut [u8]) -> io::Result<Option<(&'a [u8], SocketAddr)>> {
        match self.sock.recv_from(buf) {
            Ok((n, from)) => Ok(buf.get(..n).map(|b| (b, from))),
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
}

/// What the thread has seen, published for the API and the metrics.
#[derive(Debug, Clone, Default)]
struct Snapshot {
    running: bool,
    listening_since: Option<BootMs>,
    bind_error: Option<String>,
    links: Vec<(String, bool, Option<RouterFlag>)>,
    messages: BTreeMap<&'static str, u64>,
    servers: BTreeMap<Vec<u8>, BootMs>,
}

impl Snapshot {
    /// Counts one datagram and records the foreign server it names.
    fn hear(&mut self, bytes: &[u8], now: BootMs) {
        let kind = match parse6(bytes) {
            Ok(m) => {
                // This node has no DHCPv6 identifier while it only listens, so every server named is
                // another one.
                if let Some(id) = foreign_server(&m, &[]) {
                    self.note_server(id.to_vec(), now);
                }
                m.msg_type.name()
            }
            Err(_) => "unreadable",
        };
        self.count(kind);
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
        addr: SocketAddr,
        accept: Accept,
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
        match (want, slot.1.is_some()) {
            (true, false) => slot.1 = self.start(addr, accept),
            (false, true) => self.halt(slot.1.take()),
            _ => {}
        }
    }

    fn start(&self, addr: SocketAddr, accept: Accept) -> Option<Running> {
        let stop = Arc::new(AtomicBool::new(false));
        let (flag, snap) = (Arc::clone(&stop), Arc::clone(&self.snap));
        let spawned = std::thread::Builder::new()
            .name("wrendns-dhcp6".to_owned())
            .spawn(move || listen(addr, accept, &flag, &snap));
        match spawned {
            Ok(thread) => Some(Running { stop, thread }),
            Err(e) => {
                tracing::error!(error = %e, "the DHCPv6 thread did not start; DNS is not affected");
                None
            }
        }
    }

    fn halt(&self, running: Option<Running>) {
        if let Some(r) = running {
            r.stop.store(true, Ordering::Release);
            let _ = r.thread.join();
        }
        self.snap.store(Arc::new(Snapshot::default()));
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
        let ago = |t: BootMs| u64::try_from(now.since(t).max(0) / 1000).unwrap_or(0);
        Some(DhcpV6Status {
            enabled: v6.enabled,
            state: match (s.running, s.listening_since) {
                (true, Some(_)) => "listen_only",
                (true, None) => "bind_failed",
                (false, _) => "off",
            }
            .to_owned(),
            listen_only_secs: s.listening_since.map(ago),
            bind_error: s.bind_error.clone(),
            links: s
                .links
                .iter()
                .map(|(name, joined, flag)| DhcpV6Link {
                    name: name.clone(),
                    listening: *joined,
                    router_flag: flag.unwrap_or(RouterFlag::Unknown).name().to_owned(),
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

fn hex(id: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(id.len().saturating_mul(2));
    for b in id {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// The interfaces and what the router says on each, as published.
fn read_links(
    links: &[Link],
    listener: Option<&mut Listener>,
) -> Vec<(String, bool, Option<RouterFlag>)> {
    let flags = wrendns_net::router_flags().unwrap_or_default();
    let joined = listener.map(|l| {
        l.join(links);
        l.joined.clone()
    });
    links
        .iter()
        .map(|(index, name)| {
            let on = joined.as_ref().is_some_and(|j| j.contains(index));
            (name.clone(), on, Some(router_flag(&flags, *index)))
        })
        .collect()
}

/// The thread: binds, listens, and tries again later when the bind fails. It never sends.
fn listen(addr: SocketAddr, accept: Accept, stop: &AtomicBool, out: &ArcSwap<Snapshot>) {
    let mut s = Snapshot {
        running: true,
        ..Snapshot::default()
    };
    let mut listener: Option<Listener> = None;
    let mut lan: Vec<Link> = Vec::new();
    let mut buf = vec![0u8; MAX_MESSAGE6_LEN + 1];
    let mut refreshed: Option<std::time::Instant> = None;
    while !stop.load(Ordering::Acquire) {
        let mut changed = false;
        if refreshed.is_none_or(|t| t.elapsed() >= REFRESH) {
            refreshed = Some(std::time::Instant::now());
            if listener.is_none() {
                match Listener::bind(addr) {
                    Ok(l) => {
                        listener = Some(l);
                        s.bind_error = None;
                        s.listening_since = Some(boot_now());
                        tracing::info!(%addr, "DHCPv6: listening only, nothing is answered");
                    }
                    Err(e) => {
                        let text = e.to_string();
                        if s.bind_error.as_ref() != Some(&text) {
                            tracing::warn!(%addr, error = %e, "DHCPv6 cannot listen; DNS and DHCPv4 are not affected");
                        }
                        s.bind_error = Some(text);
                    }
                }
            }
            lan = std::fs::read_to_string("/proc/net/if_inet6")
                .map(|t| lan_links(&t))
                .unwrap_or_default();
            s.links = read_links(&lan, listener.as_mut());
            s.forget_old(boot_now());
            changed = true;
        }
        match listener.as_ref().map(|l| l.recv(&mut buf)) {
            Some(Ok(Some((bytes, from)))) => {
                if accept(&from, &lan) {
                    s.hear(bytes, boot_now());
                } else {
                    s.count("not_local");
                }
                changed = true;
            }
            Some(Ok(None)) => {}
            // A socket error or no socket: wait, so the loop never spins.
            Some(Err(_)) | None => std::thread::sleep(POLL),
        }
        if changed {
            out.store(Arc::new(s.clone()));
        }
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
}

/// The address the node listens on.
pub(crate) const fn listen_addr() -> SocketAddr {
    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, SERVER_PORT, 0, 0))
}

#[cfg(test)]
#[path = "dhcp6_tests.rs"]
mod tests;
