// SPDX-License-Identifier: AGPL-3.0-or-later
//! Free ports for tests that name a port before they bind it.
//!
//! A test that binds port 0, reads the port and closes the socket can lose it: the kernel gives the
//! same port to the next socket that asks for any (#544). The ports here lie below the range that the
//! kernel picks from, and no port is given out twice.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicU16, Ordering};

const FIRST: u16 = 14_000;
const COUNT: u16 = 18_000;

fn next() -> u16 {
    static GIVEN: AtomicU16 = AtomicU16::new(0);
    // Two test processes side by side start at different ports.
    let start = u16::try_from(std::process::id() % u32::from(COUNT)).unwrap();
    let n = GIVEN.fetch_add(1, Ordering::Relaxed);
    assert!(n < COUNT, "every test port was given out");
    FIRST + (start + n) % COUNT
}

/// An address of `ip` whose UDP port is free.
pub(crate) fn udp(ip: IpAddr) -> SocketAddr {
    loop {
        let addr = SocketAddr::new(ip, next());
        if UdpSocket::bind(addr).is_ok() {
            return addr;
        }
    }
}

/// A loopback address whose TCP port is free: a connection to it is refused.
pub(crate) fn tcp() -> SocketAddr {
    loop {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), next());
        if TcpListener::bind(addr).is_ok() {
            return addr;
        }
    }
}

#[test]
fn a_port_is_given_once_and_never_by_the_kernel() {
    let given: std::collections::BTreeSet<u16> = (0..50).map(|_| tcp().port()).collect();
    assert_eq!(given.len(), 50);
    assert!(given.iter().all(|p| *p < 32_768));
}
