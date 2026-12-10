// SPDX-License-Identifier: AGPL-3.0-or-later
//! Shared by the QUIC listener tests.

use std::sync::Arc;

/// A UDP relay in front of `server`: the first datagram of every client address is passed on to
/// `server` and everything else from the client is dropped, so a QUIC client's handshake reaches
/// the server as one unfinished connection that never goes on. Of the server's replies only a Retry
/// packet is passed back, and then the client's next datagram (its Initial with the token) is passed
/// on, once: a listener that asks for a Retry sees the connection come back, validated, and stall
/// like the others. Returns the relay's address.
#[allow(dead_code)] // each QUIC test file uses some of the helpers here
pub(crate) async fn stalling_relay(server: std::net::SocketAddr) -> std::net::SocketAddr {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::UdpSocket;

    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        // Per client: the server-facing socket (kept open for the relay's life, so the server's
        // replies have somewhere to go) and how many more datagrams of the client's to pass on.
        let mut clients: HashMap<std::net::SocketAddr, (Arc<UdpSocket>, Arc<AtomicUsize>)> =
            HashMap::new();
        let mut buf = vec![0u8; 2048];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                return;
            };
            if let std::collections::hash_map::Entry::Vacant(slot) = clients.entry(from) {
                let up = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                let allowed = Arc::new(AtomicUsize::new(1));
                let (down, back, again) =
                    (Arc::clone(&up), Arc::clone(&sock), Arc::clone(&allowed));
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 2048];
                    while let Ok((n, _)) = down.recv_from(&mut buf).await {
                        // A long header (0x80), the fixed bit (0x40) and packet type 3 (0x30) is a
                        // Retry.
                        if n > 0 && buf[0] & 0xF0 == 0xF0 {
                            again.store(1, Ordering::SeqCst);
                            let _ = back.send_to(&buf[..n], from).await;
                        }
                    }
                });
                slot.insert((up, allowed));
            }
            if let Some((up, allowed)) = clients.get(&from)
                && allowed.load(Ordering::SeqCst) > 0
            {
                allowed.fetch_sub(1, Ordering::SeqCst);
                up.send_to(&buf[..n], server).await.unwrap();
            }
        }
    });
    addr
}
