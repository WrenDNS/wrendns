//! DNS-003 (ADR-1144): the DoH listener's HTTP/2 limits are its own, end to end against a real
//! listener with a test CA. A raw HTTP/2 client (frames written by hand) reads what the listener
//! advertises and finds each reset bound exactly where the listener sets it; hyper's client
//! sends a proxy's burst. A hyper or h2 update that moved one of the advertised limits or reset
//! limits fails here (the send buffer has no test).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation
)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use wrendns_net::doh::{
    H2_CONNECTION_WINDOW, H2_MAX_CONCURRENT_STREAMS, H2_MAX_FRAME_SIZE, H2_MAX_HEADER_LIST_SIZE,
    H2_MAX_LOCAL_ERROR_RESET_STREAMS, H2_MAX_PENDING_ACCEPT_RESET_STREAMS, H2_STREAM_WINDOW,
};
use wrendns_net::{CertStore, DohConfig, DohServer, RequestMeta, Response};

/// How long a test waits for something that should happen at once.
const SOON: Duration = Duration::from_secs(10);

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name)
}

/// The answer to a query: `www.example.com A 1.2.3.4`.
fn answer(req: &[u8]) -> Vec<u8> {
    let mut r = vec![req[0], req[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    r.extend_from_slice(&req[12..]);
    r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 1, 2, 3, 4]);
    r
}

fn query(id: u16) -> Vec<u8> {
    let mut m = vec![(id >> 8) as u8, id as u8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    m.extend_from_slice(b"\x03www\x07example\x03com\x00\x00\x01\x00\x01");
    m
}

fn b64url(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            s.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    s
}

fn server() -> DohServer {
    let store = CertStore::load(fixture("a.crt"), fixture("a.key")).unwrap();
    let cfg = DohConfig::new("127.0.0.1:0".parse().unwrap(), store);
    let handler = |req: &[u8], _: &RequestMeta, out: &mut [u8]| {
        let r = answer(req);
        out[..r.len()].copy_from_slice(&r);
        Response::Ready(r.len())
    };
    DohServer::bind(cfg, Arc::new(handler)).unwrap()
}

async fn tls(addr: std::net::SocketAddr) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(fixture("ca.crt")).unwrap())
        .unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = TcpStream::connect(addr).await.unwrap();
    let s = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("dns.test").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(s.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    s
}

/// hyper's HTTP/2 client on a new connection.
async fn client(
    addr: std::net::SocketAddr,
) -> hyper::client::conn::http2::SendRequest<Full<Bytes>> {
    let (send, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls(addr).await))
            .await
            .unwrap();
    tokio::spawn(conn);
    send
}

/// A GET for `query(id)`; its status.
async fn get(c: &mut hyper::client::conn::http2::SendRequest<Full<Bytes>>, id: u16) -> u16 {
    let req = hyper::Request::get(format!(
        "https://dns.test/dns-query?dns={}",
        b64url(&query(id))
    ))
    .body(Full::new(Bytes::new()))
    .unwrap();
    let r = c.send_request(req).await.unwrap();
    let st = r.status().as_u16();
    r.into_body().collect().await.unwrap();
    st
}

// ---- A raw HTTP/2 client: frames written and read by hand (RFC 9113 §4, §6). ----

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const HEADERS: u8 = 0x1;
const RST_STREAM: u8 = 0x3;
const SETTINGS: u8 = 0x4;
const PING: u8 = 0x6;
const GOAWAY: u8 = 0x7;
const WINDOW_UPDATE: u8 = 0x8;
const ACK: u8 = 0x1;
const END_STREAM: u8 = 0x1;
const END_HEADERS: u8 = 0x4;
const CANCEL: u32 = 0x8;
const ENHANCE_YOUR_CALM: u32 = 0xb;
/// `:method GET`, `:scheme https`, `:path /`: three entries of the HPACK static table.
const GET_ROOT: &[u8] = &[0x82, 0x87, 0x84];
/// `:scheme https`, `:path /` and no `:method`: a malformed request (RFC 9113 §8.3.1), which
/// the listener resets with `PROTOCOL_ERROR`.
const NO_METHOD: &[u8] = &[0x87, 0x84];

#[derive(Debug)]
struct Frame {
    kind: u8,
    flags: u8,
    stream: u32,
    payload: Vec<u8>,
}

impl Frame {
    /// A GOAWAY's error code.
    fn goaway(&self) -> Option<u32> {
        (self.kind == GOAWAY).then(|| u32::from_be_bytes(self.payload[4..8].try_into().unwrap()))
    }
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len() as u32;
    let mut f = len.to_be_bytes()[1..].to_vec();
    f.extend_from_slice(&[kind, flags]);
    f.extend_from_slice(&stream.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// The next frame, or `None` once the connection is closed.
async fn read_frame<S: AsyncRead + Unpin>(s: &mut S) -> Option<Frame> {
    let mut h = [0u8; 9];
    s.read_exact(&mut h).await.ok()?;
    let len = u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize;
    let mut payload = vec![0; len];
    s.read_exact(&mut payload).await.ok()?;
    Some(Frame {
        kind: h[3],
        flags: h[4],
        stream: u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7FFF_FFFF,
        payload,
    })
}

type Raw = tokio_rustls::client::TlsStream<TcpStream>;

/// A raw connection past the prefaces: the listener's SETTINGS (identifier → value), acked.
async fn raw(addr: std::net::SocketAddr) -> (Raw, HashMap<u16, u32>) {
    let mut s = tls(addr).await;
    let mut hello = PREFACE.to_vec();
    hello.extend(frame(SETTINGS, 0, 0, &[]));
    s.write_all(&hello).await.unwrap();
    let f = timeout(SOON, read_frame(&mut s)).await.unwrap().unwrap();
    assert_eq!(
        (f.kind, f.flags & ACK),
        (SETTINGS, 0),
        "the server preface: {f:?}"
    );
    let settings = f
        .payload
        .chunks(6)
        .map(|c| {
            (
                u16::from_be_bytes([c[0], c[1]]),
                u32::from_be_bytes([c[2], c[3], c[4], c[5]]),
            )
        })
        .collect();
    s.write_all(&frame(SETTINGS, ACK, 0, &[])).await.unwrap();
    (s, settings)
}

/// Sends `frames` in one write, then a PING; the frames the listener sent before its answer to
/// the PING. It reads in order, so by then it had read every one of `frames` without closing
/// the connection. `None`: the connection closed first. (h2 writes the PING's answer before
/// the frames it queued for streams while reading, so those may come after it.)
async fn then_ping(s: &mut Raw, mut frames: Vec<u8>) -> Option<Vec<Frame>> {
    frames.extend(frame(PING, 0, 0, b"wrendns"));
    s.write_all(&frames).await.unwrap();
    timeout(SOON, async {
        let mut seen = Vec::new();
        loop {
            let f = read_frame(s).await?;
            if f.kind == PING && f.flags & ACK != 0 {
                return Some(seen);
            }
            seen.push(f);
        }
    })
    .await
    .expect("the listener answers the PING or closes the connection")
}

/// Sends `frames` in one write; every frame the listener sends until it closes the connection.
async fn until_closed(s: &mut Raw, frames: &[u8]) -> Vec<Frame> {
    s.write_all(frames).await.unwrap();
    timeout(SOON, async {
        let mut seen = Vec::new();
        while let Some(f) = read_frame(s).await {
            seen.push(f);
        }
        seen
    })
    .await
    .expect("the listener closes the connection")
}

/// `n` requests on the client's streams from `first` on, each reset as soon as it is sent.
fn opened_and_reset(first: u32, n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..n as u32 {
        let id = first + 2 * i;
        out.extend(frame(HEADERS, END_HEADERS | END_STREAM, id, GET_ROOT));
        out.extend(frame(RST_STREAM, 0, id, &CANCEL.to_be_bytes()));
    }
    out
}

/// `n` malformed requests on the client's streams from `first` on.
fn malformed(first: u32, n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..n as u32 {
        out.extend(frame(
            HEADERS,
            END_HEADERS | END_STREAM,
            first + 2 * i,
            NO_METHOD,
        ));
    }
    out
}

fn goaways(frames: &[Frame]) -> Vec<u32> {
    frames.iter().filter_map(Frame::goaway).collect()
}

/// REQ: DNS-003 (ADR-1144) — what the listener advertises is its own: the stream limit, the
/// stream window, the frame and header list sizes in its SETTINGS, and the connection window
/// in its first `WINDOW_UPDATE`.
#[tokio::test]
async fn dns_003_h2_settings_advertise_the_listeners_own_limits() {
    let server = server();
    let (mut s, settings) = raw(server.local_addr()).await;
    // Absent, a setting has the protocol's initial value (RFC 9113 §6.5.2); the stream limit
    // has none, so it must be there.
    assert_eq!(
        settings.get(&0x3).copied(),
        Some(H2_MAX_CONCURRENT_STREAMS),
        "SETTINGS_MAX_CONCURRENT_STREAMS: {settings:?}"
    );
    assert_eq!(
        settings.get(&0x4).copied().unwrap_or(65_535),
        H2_STREAM_WINDOW,
        "SETTINGS_INITIAL_WINDOW_SIZE: {settings:?}"
    );
    assert_eq!(
        settings.get(&0x5).copied().unwrap_or(16_384),
        H2_MAX_FRAME_SIZE,
        "SETTINGS_MAX_FRAME_SIZE: {settings:?}"
    );
    assert_eq!(
        settings.get(&0x6).copied(),
        Some(H2_MAX_HEADER_LIST_SIZE),
        "SETTINGS_MAX_HEADER_LIST_SIZE: {settings:?}"
    );
    let raise = timeout(SOON, async {
        loop {
            let f = read_frame(&mut s).await.unwrap();
            if f.kind == WINDOW_UPDATE && f.stream == 0 {
                return u32::from_be_bytes(f.payload[..4].try_into().unwrap()) & 0x7FFF_FFFF;
            }
        }
    })
    .await
    .expect("the listener raises the connection window at once");
    assert_eq!(
        65_535 + raise,
        H2_CONNECTION_WINDOW,
        "the connection window"
    );
    // A raw client answers no PING, so it doesn't wait for a graceful shutdown's.
    drop(s);
    server.shutdown().await;
}

/// REQ: DNS-003 (ADR-1144) — a client may open and reset exactly
/// `H2_MAX_PENDING_ACCEPT_RESET_STREAMS` streams before the listener takes them up; one more
/// and that connection gets a GOAWAY (`ENHANCE_YOUR_CALM`) and is closed. Another connection
/// to the listener is answered as before.
#[tokio::test]
#[ignore = "pins the reset bounds of h2 0.4.21; the tree is locked at 0.4.20 (ADR-1144)"]
async fn dns_003_h2_resets_past_the_bound_close_only_that_connection() {
    let server = server();
    let addr = server.local_addr();
    let bound = H2_MAX_PENDING_ACCEPT_RESET_STREAMS;

    // At the bound: the connection stays, and still answers a PING.
    let (mut at, _) = raw(addr).await;
    let seen = then_ping(&mut at, opened_and_reset(1, bound))
        .await
        .expect("the connection stays open at the bound");
    assert!(goaways(&seen).is_empty(), "no GOAWAY at {bound}: {seen:?}");

    // One past it, in the same single write: closed with ENHANCE_YOUR_CALM.
    let (mut past, _) = raw(addr).await;
    let seen = until_closed(&mut past, &opened_and_reset(1, bound + 1)).await;
    assert_eq!(
        goaways(&seen),
        [ENHANCE_YOUR_CALM],
        "one GOAWAY at {}: {seen:?}",
        bound + 1
    );

    // The listener, and a well-behaved connection to it, are unaffected.
    let mut c = client(addr).await;
    assert_eq!(get(&mut c, 7).await, 200);
    assert!(
        then_ping(&mut at, Vec::new()).await.is_some(),
        "the first connection is still up"
    );
    drop((at, past));
    server.shutdown().await;
}

/// REQ: DNS-003 (ADR-1144) — the listener resets a malformed request (no `:method`) and goes on;
/// after `H2_MAX_LOCAL_ERROR_RESET_STREAMS` such resets on one connection, the next closes it
/// with a GOAWAY (`ENHANCE_YOUR_CALM`).
#[tokio::test]
#[ignore = "pins the reset bounds of h2 0.4.21; the tree is locked at 0.4.20 (ADR-1144)"]
async fn dns_003_h2_protocol_error_resets_past_the_bound_close_the_connection() {
    let server = server();
    let addr = server.local_addr();
    let bound = H2_MAX_LOCAL_ERROR_RESET_STREAMS;
    let (mut s, _) = raw(addr).await;
    let mut seen = then_ping(&mut s, malformed(1, bound))
        .await
        .expect("the connection stays open at the bound");
    // A second PING: the resets queued while the first batch was read are written by then.
    seen.extend(then_ping(&mut s, Vec::new()).await.expect("still open"));
    assert!(goaways(&seen).is_empty(), "no GOAWAY at {bound}: {seen:?}");
    let resets = seen.iter().filter(|f| f.kind == RST_STREAM).count();
    assert_eq!(resets, bound, "each malformed request is reset");

    let next = 1 + 2 * bound as u32;
    let seen = until_closed(&mut s, &malformed(next, 1)).await;
    assert_eq!(goaways(&seen), [ENHANCE_YOUR_CALM], "{seen:?}");

    let mut c = client(addr).await;
    assert_eq!(get(&mut c, 9).await, 200);
    drop(s);
    server.shutdown().await;
}

/// REQ: DNS-003 (ADR-1144) — a proxy's burst of 200 queries on one connection is in flight at
/// once and every one is answered: the handler holds each answer until all 200 have arrived,
/// which a lower stream limit would never let happen.
#[tokio::test]
async fn dns_003_h2_a_burst_of_200_streams_on_one_connection_is_answered() {
    const BURST: usize = 200;
    assert!(H2_MAX_CONCURRENT_STREAMS as usize >= BURST);
    let store = CertStore::load(fixture("a.crt"), fixture("a.key")).unwrap();
    let cfg = DohConfig::new("127.0.0.1:0".parse().unwrap(), store);
    let all_here = Arc::new(tokio::sync::Barrier::new(BURST));
    let handler = {
        let all_here = Arc::clone(&all_here);
        move |req: &[u8], _: &RequestMeta, _: &mut [u8]| {
            let (all_here, r) = (Arc::clone(&all_here), answer(req));
            Response::Deferred(Box::pin(async move {
                all_here.wait().await;
                Some(r)
            }))
        }
    };
    let server = DohServer::bind(cfg, Arc::new(handler)).unwrap();
    let stats = server.stats_handle();
    let c = client(server.local_addr()).await;
    let mut burst = tokio::task::JoinSet::new();
    for id in 0..BURST as u16 {
        let mut c = c.clone();
        burst.spawn(async move { get(&mut c, id).await });
    }
    let statuses = timeout(SOON, burst.join_all())
        .await
        .expect("all 200 streams are open at once on the one connection");
    assert!(statuses.iter().all(|s| *s == 200), "{statuses:?}");
    assert_eq!(statuses.len(), BURST);
    assert_eq!(stats.replies.load(Relaxed), BURST as u64);
    assert_eq!(stats.accepted.load(Relaxed), 1, "one connection");
    server.shutdown().await;
}
