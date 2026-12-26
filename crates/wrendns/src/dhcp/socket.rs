// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-008, OPS-905 (T51.3 stages 2–3, ADR-1132) - the DHCPv4 UDP sockets.
//!
//! `ListenSocket` binds UDP `0.0.0.0:67` (or a test address) with neither `SO_REUSEADDR` nor
//! `SO_REUSEPORT`, enables `IP_PKTINFO` for arrival metadata, and exposes ONLY receive methods.
//! Only after the thread-side switch-on guard passes does [`ListenSocket::into_serving`] enable
//! `SO_BROADCAST` and promote the bound descriptor to [`DhcpSocket`], which transmits exclusively
//! through [`wrendns_net::send_v4_pktinfo`] (explicit `ipi_spec_dst` + `ipi_ifindex`, no raw
//! socket, no reuse option).

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use wrendns_net::LocalAddr;

/// Standard DHCPv4 server port (RFC 2131).
pub(crate) const DHCP_SERVER_PORT: u16 = 67;

/// Standard DHCPv4 client port (RFC 2131).
pub(crate) const DHCP_CLIENT_PORT: u16 = 68;

/// The receive buffer asked for, in bytes: some hundred packets on a system with default limits.
const RECV_BUFFER: usize = 1 << 20;

/// Receive-only UDP socket for DHCPv4 listen-only mode.
///
/// Intentionally exposes no transmit method.
#[derive(Debug)]
pub(crate) struct ListenSocket {
    inner: tokio::net::UdpSocket,
}

impl ListenSocket {
    /// Binds an IPv4 UDP socket to `addr` without `SO_REUSEADDR` or `SO_REUSEPORT` and enables
    /// `IP_PKTINFO` so incoming packets carry arrival interface and destination metadata.
    ///
    /// If another server already holds port 67 on the host, the bind fails with `EADDRINUSE`
    /// rather than sharing packets with the other server.
    pub(crate) fn bind(addr: SocketAddrV4) -> io::Result<Self> {
        let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_nonblocking(true)?;
        // REQ: CLU-004, OPS-008 - room for a burst while the thread rests; the kernel may give less.
        let _ = sock.set_recv_buffer_size(
            std::env::var("T_BUF").ok().and_then(|v| v.parse().ok()).unwrap_or(RECV_BUFFER),
        );
        sock.bind(&SockAddr::from(addr))?;
        let std_sock: std::net::UdpSocket = sock.into();
        wrendns_net::enable_v4_pktinfo(&std_sock)?;
        let inner = tokio::net::UdpSocket::from_std(std_sock)?;
        Ok(Self { inner })
    }

    /// The bound local IPv4 address and port.
    #[allow(dead_code)] // used in tests and diagnostics
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddrV4> {
        local_v4(&self.inner)
    }

    /// Receives one datagram along with its `IP_PKTINFO` local address/ifindex.
    pub(crate) async fn recv_pktinfo(
        &self,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddrV4, Option<LocalAddr>)> {
        wrendns_net::recv_v4_pktinfo(&self.inner, buf).await
    }

    /// Promotes this bound descriptor to serving mode by enabling `SO_BROADCAST` without
    /// closing or rebinding port 67.
    pub(crate) fn into_serving(self) -> io::Result<DhcpSocket> {
        self.inner.set_broadcast(true)?;
        Ok(DhcpSocket { inner: self.inner })
    }
}

/// Serving DHCPv4 UDP socket created only by promoting a [`ListenSocket`] after the switch-on
/// guard passes.
#[derive(Debug)]
pub(crate) struct DhcpSocket {
    inner: tokio::net::UdpSocket,
}

impl DhcpSocket {
    /// Binds directly in serving mode (for focused unit tests of reply source / `IP_PKTINFO`).
    #[cfg(test)]
    pub(crate) fn bind_for_test(addr: SocketAddrV4) -> io::Result<Self> {
        ListenSocket::bind(addr)?.into_serving()
    }

    /// The bound local IPv4 address and port.
    #[allow(dead_code)]
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddrV4> {
        local_v4(&self.inner)
    }

    /// Receives one datagram along with its `IP_PKTINFO` local address/ifindex.
    pub(crate) async fn recv_pktinfo(
        &self,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddrV4, Option<LocalAddr>)> {
        wrendns_net::recv_v4_pktinfo(&self.inner, buf).await
    }

    /// Sends one DHCPv4 reply pinning its source IP (`ipi_spec_dst = src_ip`) and outgoing
    /// interface (`ipi_ifindex = ifindex`) via `wrendns-net`'s `IP_PKTINFO` wrapper.
    ///
    /// REQ: OPS-008 - reply source address always equals option 54 (never a VIP).
    pub(crate) async fn send_reply(
        &self,
        payload: &[u8],
        dest: SocketAddrV4,
        src_ip: Ipv4Addr,
        ifindex: u32,
    ) -> io::Result<usize> {
        wrendns_net::send_v4_pktinfo(&self.inner, payload, dest, src_ip, ifindex).await
    }

    /// Demotes this socket back to [`ListenSocket`] when serving is switched off or held back.
    pub(crate) fn into_listen(self) -> ListenSocket {
        let _ = self.inner.set_broadcast(false);
        ListenSocket { inner: self.inner }
    }
}

/// Mode-typed socket held by the DHCP thread so listen-only cannot access [`DhcpSocket::send_reply`].
#[derive(Debug)]
pub(crate) enum ModeSocket {
    Listen(ListenSocket),
    Serving(DhcpSocket),
}

impl ModeSocket {
    /// Binds a new socket in listen-only mode.
    pub(crate) fn bind_listen(addr: SocketAddrV4) -> io::Result<Self> {
        Ok(Self::Listen(ListenSocket::bind(addr)?))
    }

    /// Whether the socket is currently in serving mode.
    pub(crate) const fn is_serving(&self) -> bool {
        matches!(self, Self::Serving(_))
    }

    /// Receives one datagram along with its `IP_PKTINFO` local metadata.
    pub(crate) async fn recv_pktinfo(
        &self,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddrV4, Option<LocalAddr>)> {
        match self {
            Self::Listen(s) => s.recv_pktinfo(buf).await,
            Self::Serving(s) => s.recv_pktinfo(buf).await,
        }
    }

    /// Promotes to serving mode if currently listen-only.
    pub(crate) fn switch_to_serving(self) -> io::Result<Self> {
        match self {
            Self::Listen(s) => Ok(Self::Serving(s.into_serving()?)),
            Self::Serving(s) => Ok(Self::Serving(s)),
        }
    }

    /// Demotes to listen-only mode if currently serving.
    pub(crate) fn switch_to_listen(self) -> Self {
        match self {
            Self::Listen(s) => Self::Listen(s),
            Self::Serving(s) => Self::Listen(s.into_listen()),
        }
    }

    /// Sends one DHCPv4 reply ONLY when in [`ModeSocket::Serving`]. Refuses in listen-only mode.
    pub(crate) async fn send_reply(
        &self,
        payload: &[u8],
        dest: SocketAddrV4,
        src_ip: Ipv4Addr,
        ifindex: u32,
    ) -> io::Result<usize> {
        match self {
            Self::Serving(s) => s.send_reply(payload, dest, src_ip, ifindex).await,
            Self::Listen(_) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "DHCP listen-only socket cannot transmit replies",
            )),
        }
    }
}

fn local_v4(sock: &tokio::net::UdpSocket) -> io::Result<SocketAddrV4> {
    match sock.local_addr()? {
        SocketAddr::V4(v4) => Ok(v4),
        SocketAddr::V6(_) => Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "DHCPv4 socket returned an IPv6 local address",
        )),
    }
}
