// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-908, OPS-905, ADR-907 (T52.5, ADR-1210) - "Check now" for DHCPv6.
//!
//! One press sends one Information-request on each interface that the node listens on, and lists the
//! servers that answer. It finds a server that gives settings only, which clients never name. It runs
//! only on an administrator's press: it takes [`AdminPress`], as the DHCPv4 check does.

use std::collections::BTreeSet;
use std::io;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use wrendns_dhcp::wire6::{MAX_MESSAGE6_LEN, Message6Type, foreign_server, parse6};

use crate::dhcp::probe::AdminPress;
use crate::dhcp6::{CLIENT_PORT, SERVER_PORT, SERVERS_GROUP};
use crate::dhcp6_answer::LinkAddrs;

/// The most servers listed.
const MAX_FOUND: usize = 32;
/// How long answers are waited for.
const WINDOW: Duration = Duration::from_secs(2);

/// The Information-request: it asks for the DNS servers and says nothing about this node.
pub(crate) fn information_request(xid: [u8; 3]) -> Vec<u8> {
    let [a, b, c] = xid;
    // Type 11; option 6 (option request): 23, the DNS servers; option 8 (elapsed time): 0.
    vec![11, a, b, c, 0, 6, 0, 2, 0, 23, 0, 8, 0, 2, 0, 0]
}

/// The server in `bytes`, when it is an answer to `xid` from a server that is not in `known`.
pub(crate) fn answered_by(bytes: &[u8], xid: [u8; 3], known: &[Vec<u8>]) -> Option<Vec<u8>> {
    let m = parse6(bytes).ok()?;
    (m.msg_type == Message6Type::Reply && m.xid == xid)
        .then(|| foreign_server(&m, known).map(<[u8]>::to_vec))
        .flatten()
}

/// Opens the client port without any reuse option, so a DHCPv6 client of the host is never disturbed.
fn open() -> Result<UdpSocket, String> {
    let bind = || -> io::Result<Socket> {
        let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_only_v6(true)?;
        // This node's own listener does not hear the question.
        sock.set_multicast_loop_v6(false)?;
        sock.bind(&SockAddr::from(SocketAddrV6::new(
            Ipv6Addr::UNSPECIFIED,
            CLIENT_PORT,
            0,
            0,
        )))?;
        Ok(sock)
    };
    bind().map(Into::into).map_err(|e| {
        if e.kind() == io::ErrorKind::AddrInUse {
            format!("UDP port {CLIENT_PORT} is in use on this host (no packet sent)")
        } else {
            format!("cannot open UDP port {CLIENT_PORT} (no packet sent): {e}")
        }
    })
}

/// Runs one check.
#[expect(
    clippy::needless_pass_by_value,
    reason = "AdminPress is a single-use proof of an administrator's press"
)]
pub(crate) fn run(
    press: AdminPress,
    links: &[LinkAddrs],
    known: &[Vec<u8>],
) -> Result<Vec<Vec<u8>>, String> {
    let _ = press;
    if links.is_empty() {
        return Err("the node listens on no interface (no packet sent)".to_owned());
    }
    let sock = open()?;
    let to: Vec<SocketAddr> = links
        .iter()
        .map(|l| SocketAddr::V6(SocketAddrV6::new(SERVERS_GROUP, SERVER_PORT, 0, l.index)))
        .collect();
    ask(&sock, &to, known, WINDOW)
}

/// Sends the question once to each of `to` and lists the servers that answer within `window`.
fn ask(
    sock: &UdpSocket,
    to: &[SocketAddr],
    known: &[Vec<u8>],
    window: Duration,
) -> Result<Vec<Vec<u8>>, String> {
    let xid: [u8; 3] = rand::random();
    let question = information_request(xid);
    let mut sent = false;
    let mut last = String::new();
    for to in to {
        match sock.send_to(&question, to) {
            Ok(_) => sent = true,
            Err(e) => last = format!("{to}: {e}"),
        }
    }
    if !sent {
        return Err(format!("the question was not sent: {last}"));
    }
    Ok(collect(sock, xid, known, window))
}

/// The servers that answer within `window`.
fn collect(sock: &UdpSocket, xid: [u8; 3], known: &[Vec<u8>], window: Duration) -> Vec<Vec<u8>> {
    let end = Instant::now() + window;
    let mut found = BTreeSet::new();
    let mut buf = [0u8; MAX_MESSAGE6_LEN + 1];
    while found.len() < MAX_FOUND {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() || sock.set_read_timeout(Some(left)).is_err() {
            break;
        }
        let Ok((n, _)) = sock.recv_from(&mut buf) else {
            break;
        };
        if let Some(id) = buf.get(..n).and_then(|b| answered_by(b, xid, known)) {
            found.insert(id);
        }
    }
    found.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dhcp6::tests::{loopback, message};

    const SERVER: [u8; 6] = [0, 4, 9, 9, 9, 9];

    #[test]
    fn ops_908_the_question_asks_for_settings_and_names_nobody() {
        let m = parse6(&information_request([1, 2, 3])).unwrap();
        assert_eq!(m.msg_type, Message6Type::InformationRequest);
        assert_eq!((m.client_id, m.server_id, m.has_ia), (None, None, false));
        assert_eq!(m.requested, vec![23]);
    }

    #[test]
    fn ops_908_only_an_answer_to_this_question_from_outside_counts() {
        let reply = message(7, &[(2, &SERVER)]);
        assert_eq!(answered_by(&reply, [1, 2, 3], &[]), Some(SERVER.to_vec()));
        assert_eq!(
            answered_by(&reply, [1, 2, 4], &[]),
            None,
            "another question"
        );
        assert_eq!(answered_by(&reply, [1, 2, 3], &[SERVER.to_vec()]), None);
        let advertise = message(2, &[(2, &SERVER)]);
        assert_eq!(answered_by(&advertise, [1, 2, 3], &[]), None);
        assert_eq!(answered_by(&message(7, &[]), [1, 2, 3], &[]), None);
    }

    #[test]
    fn ops_908_one_press_sends_one_packet_to_each_interface() {
        let server = loopback();
        let to = server.local_addr().unwrap();
        let answering = std::thread::spawn(move || {
            let mut buf = [0u8; 256];
            let (n, from) = server.recv_from(&mut buf).unwrap();
            let mut reply = message(7, &[(2, &SERVER)]);
            reply[1..4].copy_from_slice(&buf[1..4]);
            server.send_to(&reply, from).unwrap();
            // Nothing more comes for longer than the check runs.
            server
                .set_read_timeout(Some(Duration::from_millis(900)))
                .unwrap();
            assert!(server.recv_from(&mut buf).is_err(), "one packet only");
            n
        });
        let found = ask(&loopback(), &[to], &[], Duration::from_millis(400)).unwrap();
        assert_eq!(found, vec![SERVER.to_vec()]);
        assert_eq!(answering.join().unwrap(), 16);
    }
}
