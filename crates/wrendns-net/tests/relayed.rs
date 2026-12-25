// SPDX-License-Identifier: AGPL-3.0-or-later
//! CLD-901 (T36.4; `spec/14` §2.3, §12.2): DoT and DoH on a relayed stream, over an in-memory
//! duplex stream and a real rustls client, with no socket and no PROXY header. The address and
//! facts come from the caller, limits see the reported address, and the handler sees a gated,
//! relayed request.

#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::watch;
use wrendns_net::{
    CertStore, DohConfig, HostedCert, QueryHandler, Relay, RelayedDoh, RelayedDot, RelayedEnd,
    RelayedMeta, RequestMeta, Response, TcpConfig, Transport,
};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name)
}

/// What the handler saw: peer, client ID, transport, gated, relayed.
type Seen = Arc<Mutex<Vec<(SocketAddr, Option<String>, Transport, bool, bool)>>>;

/// REQ: CLD-901 — records which entry the listener called: the relayed entries must call
/// `handle_relayed` (the last field `true`), a socket never does. `handle` takes a
/// [`RequestMeta`], which has no relayed flag, and `handle_relayed` a [`RelayedMeta`], which only
/// the relayed entries build: a relayed request cannot reach `handle` without a type error.
struct Recorder(Seen);

impl Recorder {
    fn answer(&self, req: &[u8], meta: &RequestMeta, out: &mut [u8], relayed: bool) -> Response {
        self.0.lock().unwrap().push((
            meta.peer,
            meta.client_id.map(|c| c.as_str().to_owned()),
            meta.transport,
            meta.gated,
            relayed,
        ));
        let mut r = vec![req[0], req[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        r.extend_from_slice(&req[12..]);
        r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 1, 2, 3, 4]);
        out[..r.len()].copy_from_slice(&r);
        Response::Ready(r.len())
    }
}

impl QueryHandler for Recorder {
    fn handle(&self, req: &[u8], meta: &RequestMeta, out: &mut [u8]) -> Response {
        self.answer(req, meta, out, false)
    }

    fn handle_relayed(&self, req: &[u8], meta: &RelayedMeta, out: &mut [u8]) -> Response {
        self.answer(req, meta.meta(), out, true)
    }

    fn knows(&self, meta: &RequestMeta) -> bool {
        meta.client_id.is_some_and(|c| c.as_str() == "phone")
    }
}

fn query(id: u16) -> Vec<u8> {
    let mut m = vec![(id >> 8) as u8, id as u8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    m.extend_from_slice(b"\x03www\x07example\x03com\x00\x00\x01\x00\x01");
    m
}

fn tls_client(alpn: &[u8]) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(fixture("ca.crt")).unwrap())
        .unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![alpn.to_vec()];
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

fn relay(peer: &str) -> Relay {
    Relay {
        peer: peer.parse().unwrap(),
        correlation_id: *b"0123456789abcdef",
        marks: 1,
    }
}

fn dot_entry(max_per_address: usize) -> (Arc<RelayedDot<impl wrendns_net::QueryHandler>>, Seen) {
    let seen = Seen::default();
    let store = CertStore::load(fixture("a.crt"), fixture("a.key")).unwrap();
    let mut cfg = TcpConfig::new("127.0.0.1:0".parse().unwrap());
    cfg.tls = Some(store);
    cfg.max_connections_per_address = max_per_address;
    (
        Arc::new(RelayedDot::new(cfg, Arc::new(Recorder(Arc::clone(&seen)))).unwrap()),
        seen,
    )
}

fn doh_entry() -> (Arc<RelayedDoh<impl wrendns_net::QueryHandler>>, Seen) {
    let seen = Seen::default();
    let store = CertStore::load(fixture("a.crt"), fixture("a.key")).unwrap();
    let cfg = DohConfig::new("127.0.0.1:0".parse().unwrap(), store);
    (
        Arc::new(RelayedDoh::new(cfg, Arc::new(Recorder(Arc::clone(&seen)))).unwrap()),
        seen,
    )
}

async fn dot_exchange<S: AsyncReadExt + AsyncWriteExt + Unpin>(s: &mut S, id: u16) -> Vec<u8> {
    let q = query(id);
    let mut f = (q.len() as u16).to_be_bytes().to_vec();
    f.extend_from_slice(&q);
    s.write_all(&f).await.unwrap();
    s.flush().await.unwrap();
    let mut len = [0u8; 2];
    s.read_exact(&mut len).await.unwrap();
    let mut buf = vec![0; usize::from(u16::from_be_bytes(len))];
    s.read_exact(&mut buf).await.unwrap();
    buf
}

/// The server's half of a fresh in-memory stream, and the client's.
fn pipe() -> (DuplexStream, DuplexStream) {
    tokio::io::duplex(64 * 1024)
}

fn never() -> watch::Receiver<bool> {
    // A closed channel reads as a stop signal, so the sender is kept alive (leaked: a test process
    // is short).
    let (tx, rx) = watch::channel(false);
    std::mem::forget(tx);
    rx
}

#[tokio::test]
async fn cld_901_relayed_dot_is_answered_with_the_reported_address_and_a_label() {
    let (dot, seen) = dot_entry(32);
    let (srv, cli) = pipe();
    let names = Arc::new(Mutex::new(Vec::new()));
    let n2 = Arc::clone(&names);
    let d = Arc::clone(&dot);
    let task = tokio::spawn(async move {
        d.serve(srv, relay("198.51.100.7:51514"), never(), move |sni| {
            n2.lock().unwrap().push(sni.map(str::to_owned));
            true
        })
        .await
    });
    let mut tls = tls_client(b"dot")
        .connect(
            ServerName::try_from("phone.dns.test".to_owned()).unwrap(),
            cli,
        )
        .await
        .unwrap();
    for id in [1u16, 2] {
        let r = dot_exchange(&mut tls, id).await;
        assert_eq!(u16::from_be_bytes([r[0], r[1]]), id);
        assert_eq!(&r[r.len() - 4..], &[1, 2, 3, 4]);
    }
    tls.shutdown().await.unwrap();
    drop(tls);
    let end = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        end,
        RelayedEnd::Served {
            server_name: Some("phone.dns.test".into())
        },
        "the server name is returned"
    );
    assert_eq!(
        *names.lock().unwrap(),
        vec![Some("phone.dns.test".to_owned())],
        "and was shown to the caller's check"
    );
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    for s in seen.iter() {
        assert_eq!(
            s.0,
            "198.51.100.7:51514".parse().unwrap(),
            "the reported address"
        );
        assert_eq!(s.1.as_deref(), Some("phone"), "the DoT label");
        assert_eq!(s.2, Transport::Dot);
        assert!(s.3 && s.4, "gated and relayed");
    }
    let stats = dot.stats();
    assert_eq!(stats.queries.load(std::sync::atomic::Ordering::Relaxed), 2);
    assert_eq!(
        dot.relayed_stats()
            .streams
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}

#[tokio::test]
async fn cld_901_relayed_dot_closes_when_the_callers_name_check_says_no() {
    let (dot, seen) = dot_entry(32);
    let (srv, cli) = pipe();
    let d = Arc::clone(&dot);
    let task = tokio::spawn(async move {
        d.serve(srv, relay("198.51.100.7:51514"), never(), |sni| {
            sni == Some("other.dns.test")
        })
        .await
    });
    let mut tls = tls_client(b"dot")
        .connect(
            ServerName::try_from("phone.dns.test".to_owned()).unwrap(),
            cli,
        )
        .await
        .unwrap();
    let q = query(1);
    let mut f = (q.len() as u16).to_be_bytes().to_vec();
    f.extend_from_slice(&q);
    let _ = tls.write_all(&f).await;
    let mut buf = [0u8; 2];
    assert!(
        tls.read_exact(&mut buf).await.is_err(),
        "no answer: the stream was closed"
    );
    let end = task.await.unwrap();
    assert_eq!(
        end,
        RelayedEnd::SniRejected {
            server_name: Some("phone.dns.test".into())
        }
    );
    assert!(seen.lock().unwrap().is_empty(), "no query was read");
    assert_eq!(
        dot.relayed_stats()
            .sni_rejected
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}

/// The per-address cap counts the reported address: a second stream from it is refused while the
/// first is open, a stream from another reported address is served, and the first address is
/// free again once its stream has closed.
#[tokio::test]
async fn cld_901_the_per_address_limit_counts_the_reported_address() {
    let (dot, _) = dot_entry(1);
    let open = |peer: &'static str| {
        let (srv, cli) = pipe();
        let d = Arc::clone(&dot);
        let task = tokio::spawn(async move { d.serve(srv, relay(peer), never(), |_| true).await });
        (cli, task)
    };
    let connect = |cli| async move {
        tls_client(b"dot")
            .connect(
                ServerName::try_from("phone.dns.test".to_owned()).unwrap(),
                cli,
            )
            .await
            .unwrap()
    };
    let (cli_a, task_a) = open("198.51.100.7:1000");
    let mut tls_a = connect(cli_a).await;
    assert_eq!(dot_exchange(&mut tls_a, 1).await[1], 1);

    let (_cli_b, task_b) = open("198.51.100.7:2000");
    assert_eq!(task_b.await.unwrap(), RelayedEnd::PerAddressLimit);
    assert_eq!(
        dot.stats()
            .rejected_per_address
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );

    let (cli_c, task_c) = open("198.51.100.8:1000");
    let mut tls_c = connect(cli_c).await;
    assert_eq!(dot_exchange(&mut tls_c, 3).await[1], 3);
    tls_c.shutdown().await.unwrap();
    drop(tls_c);
    assert!(matches!(task_c.await.unwrap(), RelayedEnd::Served { .. }));

    tls_a.shutdown().await.unwrap();
    drop(tls_a);
    assert!(matches!(task_a.await.unwrap(), RelayedEnd::Served { .. }));
    let (cli_d, task_d) = open("198.51.100.7:3000");
    let mut tls_d = connect(cli_d).await;
    assert_eq!(dot_exchange(&mut tls_d, 4).await[1], 4);
    tls_d.shutdown().await.unwrap();
    drop(tls_d);
    assert!(matches!(task_d.await.unwrap(), RelayedEnd::Served { .. }));
}

#[tokio::test]
async fn cld_901_relayed_doh_is_answered_and_only_the_path_is_a_key() {
    let (doh, seen) = doh_entry();
    let (srv, cli) = pipe();
    let d = Arc::clone(&doh);
    let task = tokio::spawn(async move {
        d.serve(srv, relay("[2001:db8::7]:443"), never(), |sni| {
            sni == Some("dns.test")
        })
        .await
    });
    let tls = tls_client(b"h2")
        .connect(ServerName::try_from("dns.test".to_owned()).unwrap(), cli)
        .await
        .unwrap();
    let (mut send, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(conn);
    let post = |path: &str, id: u16| {
        hyper::Request::post(format!("https://dns.test{path}"))
            .header("content-type", "application/dns-message")
            .body(Full::new(Bytes::from(query(id))))
            .unwrap()
    };
    for (path, id) in [("/dns-query/Key-One", 5u16), ("/dns-query", 6)] {
        let r = send.send_request(post(path, id)).await.unwrap();
        assert_eq!(r.status(), 200);
        let body = r.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(u16::from_be_bytes([body[0], body[1]]), id);
    }
    drop(send);
    let end = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        end,
        RelayedEnd::Served {
            server_name: Some("dns.test".into())
        }
    );
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].1.as_deref(), Some("key-one"), "the path key");
    assert_eq!(seen[1].1, None, "no path key");
    for s in seen.iter() {
        assert_eq!(s.0.ip(), "2001:db8::7".parse::<std::net::IpAddr>().unwrap());
        assert_eq!(s.2, Transport::Doh);
        assert!(s.3 && s.4, "gated and relayed");
    }
}

/// A server name that is a DoT label on the DoH entry is not a key: DoH takes keys from the path
/// alone, as on a gated listener.
#[tokio::test]
async fn cld_901_relayed_doh_does_not_take_a_key_from_the_server_name() {
    let (doh, seen) = doh_entry();
    let (srv, cli) = pipe();
    let d = Arc::clone(&doh);
    let task = tokio::spawn(async move {
        d.serve(srv, relay("198.51.100.9:443"), never(), |_| true)
            .await
    });
    let tls = tls_client(b"h2")
        .connect(
            ServerName::try_from("phone.dns.test".to_owned()).unwrap(),
            cli,
        )
        .await
        .unwrap();
    let (mut send, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(conn);
    let req = hyper::Request::post("https://dns.test/dns-query")
        .header("content-type", "application/dns-message")
        .body(Full::new(Bytes::from(query(9))))
        .unwrap();
    assert_eq!(send.send_request(req).await.unwrap().status(), 200);
    drop(send);
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    assert_eq!(seen.lock().unwrap()[0].1, None);
}

/// REQ: CLD-903 (ADR-1184) — a relayed DoT connection is noted for the list of devices only with a
/// known key, so that made-up ones from the internet cannot crowd a real phone out.
#[tokio::test]
async fn cld_903_a_relayed_dot_connection_is_noted_only_with_a_known_key() {
    let dir = tempfile::tempdir().unwrap();
    let read = |x: &str| std::fs::read_to_string(fixture(x)).unwrap();
    let both = dir.path().join("hosted.pem");
    std::fs::write(&both, format!("{}{}", read("a.crt"), read("a.key"))).unwrap();
    let hosted = Arc::new(HostedCert::default());
    hosted.load(&both).unwrap();
    let mut cfg = TcpConfig::new("127.0.0.1:0".parse().unwrap());
    cfg.tls = Some(CertStore::hosted_only(Arc::clone(&hosted)));
    let dot = Arc::new(RelayedDot::new(cfg, Arc::new(Recorder(Seen::default()))).unwrap());
    for (name, noted) in [("madeup.dns.test", 0), ("phone.dns.test", 1)] {
        let (srv, cli) = pipe();
        let d = Arc::clone(&dot);
        let task = tokio::spawn(async move {
            d.serve(srv, relay("198.51.100.7:51514"), never(), |_| true)
                .await
        });
        let sni = ServerName::try_from(name.to_owned()).unwrap();
        let mut tls = tls_client(b"dot").connect(sni, cli).await.unwrap();
        dot_exchange(&mut tls, 1).await;
        let users = hosted.take_users();
        assert_eq!(users.len(), noted, "{name}");
        assert!(users.keys().all(|u| u.relayed && u.gated));
        drop(tls);
        task.await.unwrap();
    }
}

/// The one field a relayed stream adds to the request facts must not grow them.
#[test]
fn cld_901_request_meta_did_not_grow() {
    assert_eq!(std::mem::size_of::<RequestMeta>(), 124);
}
