// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-008, OPS-905 (T51.3 stage 2, ADR-1132) - the listen-only DHCPv4 socket.
//!
//! Binds UDP `0.0.0.0:67` (or a test address) with neither `SO_REUSEADDR` nor `SO_REUSEPORT`,
//! and exposes ONLY receive methods. The absence of any send method is the structural proof that
//! listen-only mode never puts a packet on the wire.

use std::io;
use std::net::{SocketAddr, SocketAddrV4};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

/// Standard DHCPv4 server port (RFC 2131).
pub(crate) const DHCP_SERVER_PORT: u16 = 67;

/// Receive-only UDP socket for DHCPv4 listen-only mode.
///
/// Intentionally exposes no transmit method.
#[derive(Debug)]
pub(crate) struct ListenSocket {
    inner: tokio::net::UdpSocket,
}

impl ListenSocket {
    /// Binds an IPv4 UDP socket to `addr` without `SO_REUSEADDR` or `SO_REUSEPORT`.
    ///
    /// If another server already holds port 67 on the host, the bind fails with `EADDRINUSE`
    /// rather than sharing packets with the other server.
    pub(crate) fn bind(addr: SocketAddrV4) -> io::Result<Self> {
        let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_nonblocking(true)?;
        sock.bind(&SockAddr::from(addr))?;
        let std_sock: std::net::UdpSocket = sock.into();
        let inner = tokio::net::UdpSocket::from_std(std_sock)?;
        Ok(Self { inner })
    }

    /// The bound local IPv4 address and port.
    #[allow(dead_code)] // used in tests and diagnostics
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddrV4> {
        match self.inner.local_addr()? {
            SocketAddr::V4(v4) => Ok(v4),
            SocketAddr::V6(_) => Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "DHCPv4 socket returned an IPv6 local address",
            )),
        }
    }

    /// Receives one datagram from the socket.
    pub(crate) async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf).await
    }
}
