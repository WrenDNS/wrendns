// SPDX-License-Identifier: AGPL-3.0-or-later
//! DNS-003, DNS-004 (ADR-1144) — a small loopback load test of the DoH (HTTP/2) and DoQ
//! listeners with cache-hit answers: N clients, each on its own connection, ask one query after
//! another for a fixed time, and the test prints queries per second and the p50 and p99 latency.
//! It exists to compare two builds of the listeners (the per-request deadlines and per-connection
//! watch cost something on the hot path), so it uses only API both builds have. It asserts
//! nothing about speed and is ignored by default:
//!
//! ```text
//! cargo test --release -p wrendns-net --test listener_load -- --ignored --nocapture --test-threads=1
//! ```
//!
//! `LOAD_CLIENTS` (default 64) and `LOAD_SECS` (default 5) change the shape. Run both builds on
//! the same machine, one after the other, and compare the lines starting `load:`.

#![allow(
    clippy::unwrap_used,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss
)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::crypto::rustls::QuicClientConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::net::TcpStream;
use wrendns_net::{CertStore, DohConfig, DohServer, DoqConfig, DoqServer, RequestMeta, Response};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name)
}

fn env_num(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn handler(req: &[u8], _: &RequestMeta, out: &mut [u8]) -> Response {
    let mut r = vec![req[0], req[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    r.extend_from_slice(&req[12..]);
    r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 1, 2, 3, 4]);
    out[..r.len()].copy_from_slice(&r);
    Response::Ready(r.len())
}

fn query() -> Vec<u8> {
    let mut m = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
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

fn roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(fixture("ca.crt")).unwrap())
        .unwrap();
    roots
}

fn report(what: &str, clients: u64, secs: u64, mut lat: Vec<Duration>) {
    lat.sort();
    let n = lat.len();
    let pct = |p: f64| lat[(((n as f64) * p) as usize).min(n - 1)];
    println!(
        "load: {what:<10} clients {clients:>3}  {:>8.0} qps  p50 {:>6} us  p99 {:>6} us  ({n} queries)",
        n as f64 / secs as f64,
        pct(0.50).as_micros(),
        pct(0.99).as_micros(),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a load measurement, run by hand (see the module docs)"]
async fn load_doh_http2() {
    let (clients, secs) = (env_num("LOAD_CLIENTS", 64), env_num("LOAD_SECS", 5));
    let store = CertStore::load(fixture("a.crt"), fixture("a.key")).unwrap();
    let mut cfg = DohConfig::new("127.0.0.1:0".parse().unwrap(), store);
    cfg.max_connections_per_address = 0;
    let server = DohServer::bind(cfg, Arc::new(handler)).unwrap();
    let addr = server.local_addr();
    let path = format!("https://dns.test/dns-query?dns={}", b64url(&query()));
    let end = Instant::now() + Duration::from_secs(secs);
    let mut tasks = Vec::new();
    for _ in 0..clients {
        let path = path.clone();
        tasks.push(tokio::spawn(async move {
            let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots())
            .with_no_client_auth();
            tls.alpn_protocols = vec![b"h2".to_vec()];
            let tcp = TcpStream::connect(addr).await.unwrap();
            let tls = tokio_rustls::TlsConnector::from(Arc::new(tls))
                .connect(ServerName::try_from("dns.test").unwrap(), tcp)
                .await
                .unwrap();
            let (mut send, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                    .await
                    .unwrap();
            tokio::spawn(conn);
            let mut lat = Vec::new();
            while Instant::now() < end {
                let req = hyper::Request::get(&path)
                    .body(Full::new(Bytes::new()))
                    .unwrap();
                let t = Instant::now();
                let r = send.send_request(req).await.unwrap();
                assert_eq!(r.status().as_u16(), 200);
                r.into_body().collect().await.unwrap();
                lat.push(t.elapsed());
            }
            lat
        }));
    }
    let mut all = Vec::new();
    for t in tasks {
        all.extend(t.await.unwrap());
    }
    report("doh-h2", clients, secs, all);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a load measurement, run by hand (see the module docs)"]
async fn load_doq() {
    let (clients, secs) = (env_num("LOAD_CLIENTS", 64), env_num("LOAD_SECS", 5));
    let store = CertStore::load(fixture("a.crt"), fixture("a.key")).unwrap();
    let mut cfg = DoqConfig::new("127.0.0.1:0".parse().unwrap(), store);
    cfg.max_connections_per_address = 0;
    let server = DoqServer::bind(&cfg, Arc::new(handler)).unwrap();
    let addr: SocketAddr = server.local_addr();
    let mut framed = vec![0u8; 2];
    let mut q = query();
    q[0] = 0;
    framed[..2].copy_from_slice(&(q.len() as u16).to_be_bytes());
    framed.extend_from_slice(&q);
    let end = Instant::now() + Duration::from_secs(secs);
    let mut tasks = Vec::new();
    for _ in 0..clients {
        let framed = framed.clone();
        tasks.push(tokio::spawn(async move {
            let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots())
            .with_no_client_auth();
            tls.alpn_protocols = vec![b"doq".to_vec()];
            let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(
                QuicClientConfig::try_from(tls).unwrap(),
            )));
            let conn = ep.connect(addr, "dns.test").unwrap().await.unwrap();
            let mut lat = Vec::new();
            while Instant::now() < end {
                let t = Instant::now();
                let (mut send, mut recv) = conn.open_bi().await.unwrap();
                send.write_all(&framed).await.unwrap();
                send.finish().unwrap();
                let data = recv.read_to_end(70_000).await.unwrap();
                assert!(data.len() > 14);
                lat.push(t.elapsed());
            }
            lat
        }));
    }
    let mut all = Vec::new();
    for t in tasks {
        all.extend(t.await.unwrap());
    }
    report("doq", clients, secs, all);
    server.shutdown().await;
}
