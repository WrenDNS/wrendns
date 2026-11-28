//! DNS-001 over TCP (RFC 7766): pipelining, idle timeout, connection cap, shutdown.

#![allow(
    clippy::unwrap_used,
    clippy::cast_possible_truncation,
    clippy::unnecessary_wraps
)]

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use wrendns_net::{RequestMeta, Response, TcpConfig, TcpServer};

fn echo(req: &[u8], _: &RequestMeta, out: &mut [u8]) -> Response {
    out[..req.len()].copy_from_slice(req);
    out[2] |= 0x80;
    Response::Ready(req.len())
}

fn frame(id: u16) -> Vec<u8> {
    let msg = [(id >> 8) as u8, id as u8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    let mut f = (msg.len() as u16).to_be_bytes().to_vec();
    f.extend_from_slice(&msg);
    f
}

async fn read_frame(s: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 2];
    s.read_exact(&mut len).await?;
    let mut buf = vec![0; usize::from(u16::from_be_bytes(len))];
    s.read_exact(&mut buf).await?;
    Ok(buf)
}

fn cfg() -> TcpConfig {
    TcpConfig::new("127.0.0.1:0".parse().unwrap())
}

// REQ: DNS-001, CLU-004 (T24.32) — a listener on the wildcard accepts on every local address (the
// 127/8 range stands in for VLAN interface addresses and a VIP).
#[tokio::test]
async fn dns_001_tcp_wildcard_accepts_on_every_local_address() {
    let server =
        TcpServer::bind(TcpConfig::new("0.0.0.0:0".parse().unwrap()), Arc::new(echo)).unwrap();
    let port = server.local_addr().port();
    for last in [1u8, 2, 3] {
        let mut s = TcpStream::connect(format!("127.0.0.{last}:{port}"))
            .await
            .unwrap();
        s.write_all(&frame(u16::from(last))).await.unwrap();
        let r = read_frame(&mut s).await.unwrap();
        assert_eq!(r[1], last);
    }
    server.shutdown().await;
}

#[tokio::test]
async fn dns_001_tcp_pipelined_queries() {
    let server = TcpServer::bind(cfg(), Arc::new(echo)).unwrap();
    let mut s = TcpStream::connect(server.local_addr()).await.unwrap();
    // Three queries in a single write (RFC 7766 §6.2.1.1 pipelining).
    let mut batch = Vec::new();
    for id in [1u16, 2, 3] {
        batch.extend(frame(id));
    }
    s.write_all(&batch).await.unwrap();
    for id in [1u16, 2, 3] {
        let r = read_frame(&mut s).await.unwrap();
        assert_eq!(u16::from_be_bytes([r[0], r[1]]), id);
        assert_eq!(r[2] & 0x80, 0x80);
    }
    server.shutdown().await;
}

#[tokio::test]
async fn dns_001_tcp_deferred_answers_are_written_out_of_order() {
    // ID 1 is slow (simulated upstream), ID 2 is immediate: 2 must not wait behind 1.
    let handler = |req: &[u8], _: &RequestMeta, out: &mut [u8]| -> Response {
        if req[1] == 1 {
            let mut owned = req.to_vec();
            return Response::Deferred(Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(200)).await;
                owned[2] |= 0x80;
                Some(owned)
            }));
        }
        echo(
            req,
            &RequestMeta {
                peer: "0.0.0.0:0".parse().unwrap(),
                local: None,
                transport: wrendns_net::Transport::Tcp,
                client_id: None,
                gated: false,
                relayed: false,
            },
            out,
        )
    };
    let server = TcpServer::bind(cfg(), Arc::new(handler)).unwrap();
    let mut s = TcpStream::connect(server.local_addr()).await.unwrap();
    let mut batch = frame(1);
    batch.extend(frame(2));
    s.write_all(&batch).await.unwrap();
    let first = read_frame(&mut s).await.unwrap();
    let second = read_frame(&mut s).await.unwrap();
    assert_eq!(first[1], 2, "fast answer first");
    assert_eq!(second[1], 1, "slow answer still delivered");
    server.shutdown().await;
}

#[tokio::test]
async fn dns_001_tcp_idle_timeout_closes() {
    let mut c = cfg();
    c.idle_timeout = Duration::from_millis(200);
    let server = TcpServer::bind(c, Arc::new(echo)).unwrap();
    let mut s = TcpStream::connect(server.local_addr()).await.unwrap();
    let mut buf = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf))
        .await
        .expect("server should close the idle connection");
    assert_eq!(n.unwrap_or(0), 0, "EOF after idle timeout");
    assert_eq!(
        server
            .stats()
            .idle_closed
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    server.shutdown().await;
}

#[tokio::test]
async fn dns_001_tcp_connection_cap() {
    let mut c = cfg();
    c.max_connections = 1;
    let server = TcpServer::bind(c, Arc::new(echo)).unwrap();
    let mut first = TcpStream::connect(server.local_addr()).await.unwrap();
    first.write_all(&frame(1)).await.unwrap();
    read_frame(&mut first).await.unwrap(); // first is established and served

    let mut second = TcpStream::connect(server.local_addr()).await.unwrap();
    let _ = second.write_all(&frame(2)).await;
    let r = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut second)).await;
    assert!(
        matches!(r, Ok(Err(_))),
        "second connection should be closed"
    );
    assert_eq!(
        server
            .stats()
            .rejected
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    server.shutdown().await;
}

/// REQ: DNS-001 (RFC 7766 §6.2.3) — a client that sends queries but never reads the answers
/// must not hold its connection (and its slot) forever: once a write stalls for the idle
/// timeout the server closes it, and the slot serves the next client.
#[tokio::test]
async fn dns_001_tcp_slow_reader_is_closed() {
    // Big answers fill the socket buffers quickly.
    fn big(req: &[u8], _: &RequestMeta, out: &mut [u8]) -> Response {
        out[..12].copy_from_slice(&req[..12]);
        out[2] |= 0x80;
        Response::Ready(60_000)
    }
    let mut c = cfg();
    c.idle_timeout = Duration::from_millis(300);
    c.max_connections = 1;
    let server = TcpServer::bind(c, Arc::new(big)).unwrap();
    let mut stuck = TcpStream::connect(server.local_addr()).await.unwrap();
    // Queries without ever reading: the kernel buffers fill and the server's writes stall.
    let mut batch = Vec::new();
    for id in 0..2000u16 {
        batch.extend(frame(id));
    }
    let _ = tokio::time::timeout(Duration::from_secs(1), stuck.write_all(&batch)).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;

    let mut next = TcpStream::connect(server.local_addr()).await.unwrap();
    next.write_all(&frame(7)).await.unwrap();
    let r = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut next)).await;
    assert!(
        matches!(r, Ok(Ok(_))),
        "the stalled connection should have been closed and its slot freed: {r:?}"
    );
    assert_eq!(
        server
            .stats()
            .stalled_closed
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    drop(stuck);
    server.shutdown().await;
}

/// REQ: DNS-001 — a length prefix beyond any real query closes the connection instead of
/// buffering up to 64 KiB per connection on the client's say-so.
#[tokio::test]
async fn dns_001_tcp_oversized_query_closes_connection() {
    let server = TcpServer::bind(cfg(), Arc::new(echo)).unwrap();
    let mut s = TcpStream::connect(server.local_addr()).await.unwrap();
    s.write_all(&[0x20, 0x00, 1, 2, 3]).await.unwrap(); // claims 8192 bytes
    let r = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut s)).await;
    assert!(matches!(r, Ok(Err(_))), "{r:?}");
    server.shutdown().await;
}

#[tokio::test]
async fn dns_001_tcp_runt_length_closes_connection() {
    let server = TcpServer::bind(cfg(), Arc::new(echo)).unwrap();
    let mut s = TcpStream::connect(server.local_addr()).await.unwrap();
    s.write_all(&[0, 3, 1, 2, 3]).await.unwrap();
    let r = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut s)).await;
    assert!(matches!(r, Ok(Err(_))));
    server.shutdown().await;
}

/// REQ: DNS-001 (review 01 q2) — one client address can't hold every connection slot: the
/// third connection from 127.0.0.1 is closed with a per-address cap of 2 (and counted), the
/// ones already open keep working, and a slot is free again once one of them closes.
#[tokio::test]
async fn dns_001_tcp_per_address_cap() {
    let mut c = cfg();
    c.max_connections_per_address = 2;
    let server = TcpServer::bind(c, Arc::new(echo)).unwrap();
    let mut first = TcpStream::connect(server.local_addr()).await.unwrap();
    let mut second = TcpStream::connect(server.local_addr()).await.unwrap();
    for conn in [&mut first, &mut second] {
        conn.write_all(&frame(1)).await.unwrap();
        read_frame(conn).await.unwrap();
    }
    let mut third = TcpStream::connect(server.local_addr()).await.unwrap();
    let _ = third.write_all(&frame(3)).await;
    let r = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut third)).await;
    assert!(matches!(r, Ok(Err(_))), "the third is closed: {r:?}");
    assert_eq!(
        server
            .stats()
            .rejected_per_address
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    // The open ones are unaffected, and closing one frees its place.
    first.write_all(&frame(4)).await.unwrap();
    read_frame(&mut first).await.unwrap();
    drop(second);
    let mut reused = false;
    for _ in 0..50 {
        let mut again = TcpStream::connect(server.local_addr()).await.unwrap();
        if again.write_all(&frame(5)).await.is_ok() && read_frame(&mut again).await.is_ok() {
            reused = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(reused, "a place came back after a close");
    server.shutdown().await;
}

/// REQ: DNS-001 — 0 turns the per-address cap off.
#[tokio::test]
async fn dns_001_tcp_per_address_cap_zero_is_unlimited() {
    let mut c = cfg();
    c.max_connections_per_address = 0;
    let server = TcpServer::bind(c, Arc::new(echo)).unwrap();
    let mut open = Vec::new();
    for i in 0..40u16 {
        let mut s = TcpStream::connect(server.local_addr()).await.unwrap();
        s.write_all(&frame(i)).await.unwrap();
        read_frame(&mut s).await.unwrap();
        open.push(s);
    }
    assert_eq!(
        server
            .stats()
            .rejected_per_address
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    server.shutdown().await;
}

/// REQ: CLU-014 (AC 1) — `Response::Close` (a failover drill's target): no answer, and the
/// connection is closed, like a dead server; another connection is answered as usual.
#[tokio::test]
async fn clu_014_close_ends_the_connection_without_an_answer() {
    let handler = |req: &[u8], meta: &RequestMeta, out: &mut [u8]| -> Response {
        if req[1] == 9 {
            return Response::Close;
        }
        echo(req, meta, out)
    };
    let server = TcpServer::bind(cfg(), Arc::new(handler)).unwrap();
    let mut s = TcpStream::connect(server.local_addr()).await.unwrap();
    s.write_all(&frame(9)).await.unwrap();
    let mut buf = [0u8; 2];
    let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
        .await
        .expect("closed promptly, not left hanging")
        .unwrap_or(0);
    assert_eq!(n, 0, "closed without a response");
    let mut other = TcpStream::connect(server.local_addr()).await.unwrap();
    other.write_all(&frame(1)).await.unwrap();
    assert_eq!(read_frame(&mut other).await.unwrap()[1], 1);
    server.shutdown().await;
}
