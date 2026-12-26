//! Network listeners (UDP/TCP/DoT/DoH/DoQ). The only crate allowed `unsafe`.
//!
//! Part of WrenDNS. See `spec/02-architecture.md` §2–3 and `spec/03` §1.
//!
//! REQ: NFR-003 — all `unsafe` lives in the private `sys` module (Linux syscalls) and in
//! `stacks` (the watchdog's thread stacks, OPS-012), and every block carries a `// SAFETY:`
//! justification (enforced by `clippy::undocumented_unsafe_blocks`).

pub mod doh;
pub mod doh3;
pub mod doq;
pub mod handler;
pub mod iface;
pub mod ifaddrs;
pub mod legacy_env;
pub mod neigh;
pub mod peer_limit;
pub mod proxy;
mod quic_limits;
pub mod ra_flags;
pub mod relay;
#[cfg(target_os = "linux")]
pub mod stacks;
#[cfg(target_os = "linux")]
mod sys;
pub mod tcp;
pub mod tls;
pub mod udp;
pub mod worker;

pub use doh::{
    DohConfig, DohServer, DohStats, UI_MAX_CONNECTIONS, UI_MAX_PER_ADDRESS, UiBehind, host_of,
};
pub use doh3::{Doh3Config, Doh3Server};
pub use doq::{DoqConfig, DoqServer, DoqStats};
pub use handler::{
    ClientId, Deferred, QueryHandler, RelayedMeta, RequestMeta, Response, Transport,
};
pub use iface::{IfaceAddr, Ipv4Interface, ipv4_interfaces};
pub use ifaddrs::{IfAddr, local_addrs};
pub use neigh::{Neighbor, neighbors};
pub use ra_flags::{LinkRouterFlags, router_flags};
pub use relay::{Relay, RelayedDoh, RelayedDot, RelayedEnd, RelayedStats};
#[cfg(target_os = "linux")]
pub use sys::MappedFile;

/// REQ: NFR-002 (T10.2) — elsewhere a "mapped" file is read into memory.
#[cfg(not(target_os = "linux"))]
#[derive(Debug)]
pub struct MappedFile(Box<[u8]>);

#[cfg(not(target_os = "linux"))]
impl MappedFile {
    pub fn open(path: &std::path::Path) -> std::io::Result<Self> {
        Ok(Self(std::fs::read(path)?.into_boxed_slice()))
    }

    pub fn release(&self) {}
}

#[cfg(not(target_os = "linux"))]
impl std::ops::Deref for MappedFile {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(not(target_os = "linux"))]
impl AsRef<[u8]> for MappedFile {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}
pub use tcp::{IDLE_TIMEOUT, TcpConfig, TcpServer, TcpStats};
pub use tls::{CertStore, HostedCert, HostedUser};
pub use udp::{LocalAddr, UdpConfig, UdpListener, WorkerStats};

/// Lowers the calling thread's CPU priority to at least `nice` (0–19), for background work
/// that must never slow queries, such as list compilation (`spec/05` §3.4). Best effort: a
/// no-op off Linux.
pub fn lower_thread_priority(nice: i32) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        sys::lower_thread_priority(nice)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = nice;
        Ok(())
    }
}

/// Makes the calling thread background-only, for work that must never delay a query (list
/// compilation, index builds; `spec/05` §3.4): `SCHED_IDLE` on Linux, so it only uses CPU
/// nobody else wants and yields the moment a worker wakes. Falls back to nice 19 where
/// `SCHED_IDLE` isn't allowed. Best effort: a no-op off Linux.
pub fn background_thread() {
    #[cfg(target_os = "linux")]
    {
        if sys::idle_thread().is_err() {
            let _ = sys::lower_thread_priority(19);
        }
    }
}

/// Default worker count: available parallelism (which honors cgroup CPU quotas on Linux),
/// per `spec/08` §3.3.
pub fn default_workers() -> usize {
    std::thread::available_parallelism().map_or(1, std::num::NonZero::get)
}

/// REQ: NFR-001 (T10.2) — the allocator returns freed memory to the OS at once (call early in
/// `main`). A no-op off Linux.
pub fn allocator_purge_at_once() {
    #[cfg(target_os = "linux")]
    sys::allocator_purge_at_once();
}

/// REQ: NFR-001, OBS-902 (ADR-1008 (h)) — after a rare, allocation-heavy job (the GeoIP build),
/// the allocator gives the calling thread's freed pages and the arenas' free memory back to the
/// OS at once. Call it on the thread that did the work, once the work's buffers are dropped. A
/// no-op off Linux.
pub fn allocator_collect() {
    #[cfg(target_os = "linux")]
    sys::allocator_collect();
}

/// REQ: DSC-002 (ADR-934) — the text of this process's `/proc/self/io`, read through a descriptor
/// opened before [`worker::prepare_spawn`] made the process not dumpable (a non-root process
/// can't open the file itself after that). `None` off Linux or without the file.
pub fn self_io_text() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        sys::self_io_text()
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// REQ: NFR-001 (T10.2) — drops this process's resident copies of its executable's code and
/// constants, after work that runs once (start-up, a list compile): what's still in use comes
/// back from the page cache on its next access. Returns the bytes trimmed (0 off Linux).
pub fn trim_executable_pages() -> u64 {
    #[cfg(target_os = "linux")]
    {
        sys::trim_executable_pages().unwrap_or(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// REQ: OPS-903, NFR-003 (T43.2; ADR-1125 point 15k) — marks every open descriptor of this
/// process numbered `first` or above close-on-exec, so no child it starts inherits one. The
/// update helper calls it before anything else: systemd passes an `Accept=yes` connection as
/// descriptor 3 as well as on standard input. Returns how many descriptors it changed. Lives
/// here because it needs `fcntl` on a descriptor number, and only this crate may use `unsafe`.
/// Off Linux, nothing.
pub fn close_on_exec_from(first: i32) -> std::io::Result<usize> {
    #[cfg(target_os = "linux")]
    {
        sys::close_on_exec_from(first)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = first;
        Ok(0)
    }
}

/// REQ: CLU-008 (T6.11) — the size and free space (for unprivileged users) of the filesystem
/// holding `path`, in bytes: `(total, available)`. `None` off Linux or when it can't be read.
/// Lives here because it needs a syscall, and only this crate may use `unsafe`.
pub fn filesystem_space(path: &std::path::Path) -> Option<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        sys::statvfs(path).ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        None
    }
}

/// REQ: OPS-008 (T51.3 stage 3) — enables `IP_PKTINFO` on an IPv4 UDP socket so incoming packets
/// report their local interface/address and outgoing DHCP replies pin their source address.
pub fn enable_v4_pktinfo(sock: &std::net::UdpSocket) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        sys::enable_pktinfo(sock, false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = sock;
        Ok(())
    }
}

/// REQ: OPS-008 (T51.3 stage 3) — receives one IPv4 UDP datagram and its `IP_PKTINFO` local
/// address/ifindex (`None` off Linux) asynchronously on a Tokio UDP socket.
pub async fn recv_v4_pktinfo(
    sock: &tokio::net::UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, std::net::SocketAddrV4, Option<LocalAddr>)> {
    #[cfg(target_os = "linux")]
    {
        sock.async_io(tokio::io::Interest::READABLE, || {
            sys::recv_v4_pktinfo(sock, buf)
        })
        .await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let (n, peer) = sock.recv_from(buf).await?;
        match peer {
            std::net::SocketAddr::V4(v4) => Ok((n, v4, None)),
            std::net::SocketAddr::V6(_) => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "expected IPv4 peer address",
            )),
        }
    }
}

/// REQ: OPS-008 (T51.3 stage 3) — sends one IPv4 UDP datagram with explicit `IP_PKTINFO`
/// (`ipi_spec_dst = src_ip`, `ipi_ifindex = ifindex`) on Linux; falls back to `send_to` elsewhere.
pub async fn send_v4_pktinfo(
    sock: &tokio::net::UdpSocket,
    payload: &[u8],
    dest: std::net::SocketAddrV4,
    src_ip: std::net::Ipv4Addr,
    ifindex: u32,
) -> std::io::Result<usize> {
    #[cfg(target_os = "linux")]
    {
        sock.async_io(tokio::io::Interest::WRITABLE, || {
            sys::send_v4_pktinfo(sock, payload, dest, src_ip, ifindex)
        })
        .await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (src_ip, ifindex);
        sock.send_to(payload, dest).await
    }
}

/// REQ: OPS-908 (T52.5) — turns on the reporting of the address and interface that each datagram on
/// a UDP socket came to. Linux only; elsewhere it does nothing.
///
/// # Errors
///
/// When the kernel refuses the socket option.
pub fn enable_pktinfo(sock: &std::net::UdpSocket) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        sys::enable_pktinfo(sock, sock.local_addr()?.is_ipv6())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = sock;
        Ok(())
    }
}

/// REQ: OPS-908 (T52.5) — receives one datagram on a blocking UDP socket, with the address it was
/// sent to and its interface (`None` when the socket does not report them).
///
/// # Errors
///
/// The socket's error; `WouldBlock` when its read timeout passed.
pub fn recv_with_local(
    sock: &std::net::UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, std::net::SocketAddr, Option<LocalAddr>)> {
    #[cfg(target_os = "linux")]
    {
        sys::recv_pktinfo(sock, buf)
    }
    #[cfg(not(target_os = "linux"))]
    {
        sock.recv_from(buf).map(|(n, peer)| (n, peer, None))
    }
}

/// REQ: OPS-908 (T52.5) — sends one datagram from the address and interface in `local`.
///
/// # Errors
///
/// The socket's error.
pub fn send_from(
    sock: &std::net::UdpSocket,
    payload: &[u8],
    dest: std::net::SocketAddr,
    local: LocalAddr,
) -> std::io::Result<usize> {
    #[cfg(target_os = "linux")]
    {
        sys::send_from(sock, payload, dest, local)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = local;
        sock.send_to(payload, dest)
    }
}
