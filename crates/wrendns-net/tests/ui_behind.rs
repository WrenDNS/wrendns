// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-931 (ADR-1185 points 5 to 7) — the web UI behind a DoH listener, end to end over sockets: which
//! connection is whose, who is let in, and what neither side takes from the other.

#![allow(clippy::unwrap_used)]

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::watch;
use wrendns_net::{
    CertStore, Doh3Config, Doh3Server, DohConfig, DohServer, HostedCert, RequestMeta, Response,
    UI_MAX_CONNECTIONS, UI_MAX_PER_ADDRESS, UiBehind,
};

const UI: &str = "example.wrendns.net";
const LABEL: &str = "n-yl4ylhz6.example.wrendns.net";
/// The name of the DoH listener's own certificate.
const DOH: &str = "dns.test";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name)
}

/// A UI that says its name and its client, once for each connection, and then keeps it open.
#[derive(Debug)]
struct Fake {
    names: Arc<HostedCert>,
    home: AtomicBool,
    up: AtomicBool,
    served: Mutex<Vec<(String, SocketAddr)>>,
}

impl UiBehind for Fake {
    fn admits(&self, peer: IpAddr) -> bool {
        assert!(peer.is_loopback());
        self.home.load(Ordering::Relaxed)
    }

    fn tls(&self) -> Option<Arc<rustls::ServerConfig>> {
        let store = CertStore::hosted_only(Arc::clone(&self.names));
        (self.up.load(Ordering::Relaxed)).then(|| store.server_config(&[b"http/1.1"]).unwrap())
    }

    fn serve(
        &self,
        mut tls: tokio_rustls::server::TlsStream<TcpStream>,
        name: String,
        (_, peer): (SocketAddr, SocketAddr),
        _stop: watch::Receiver<bool>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        self.served.lock().unwrap().push((name, peer));
        Box::pin(async move {
            tls.write_all(b"the ui").await.unwrap();
            tls.flush().await.unwrap();
            // An open page that never ends by itself.
            let mut buf = [0u8; 64];
            while tls.read(&mut buf).await.is_ok_and(|n| n > 0) {}
        })
    }
}

struct Rig {
    server: DohServer,
    ui: Arc<Fake>,
    client: rustls::ClientConfig,
    ui_leaf: Vec<u8>,
}

fn no_dns(_: &[u8], _: &RequestMeta, _: &mut [u8]) -> Response {
    Response::Drop
}

/// The UI's certificate for `UI` and `LABEL`, and a client that trusts it and the fixtures' CA.
fn names(dir: &Path) -> (Arc<HostedCert>, rustls::ClientConfig, Vec<u8>) {
    let made = rcgen::generate_simple_self_signed(vec![UI.to_owned(), LABEL.to_owned()]).unwrap();
    let file = dir.join("ui.pem");
    std::fs::write(&file, made.cert.pem() + &made.signing_key.serialize_pem()).unwrap();
    let names = Arc::new(HostedCert::default());
    names.load(&file).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    let ca = CertificateDer::from_pem_file(fixture("ca.crt")).unwrap();
    roots.add(ca).unwrap();
    roots.add(made.cert.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    // As a browser offers them.
    client.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    (names, client, made.cert.der().to_vec())
}

fn rig(dir: &Path, edit: impl FnOnce(&mut DohConfig)) -> Rig {
    let (names, client, ui_leaf) = names(dir);
    let ui = Arc::new(Fake {
        names: Arc::clone(&names),
        home: AtomicBool::new(true),
        up: AtomicBool::new(true),
        served: Mutex::default(),
    });
    let store = CertStore::load(fixture("b.crt"), fixture("b.key")).unwrap();
    let mut cfg = DohConfig::new("127.0.0.1:0".parse().unwrap(), store);
    cfg.ui_names = Some(names);
    cfg.ui = Some(ui.clone());
    edit(&mut cfg);
    Rig {
        server: DohServer::bind(cfg, Arc::new(no_dns)).unwrap(),
        ui,
        client,
        ui_leaf,
    }
}

type Tls = tokio_rustls::client::TlsStream<TcpStream>;

impl Rig {
    async fn dial(&self, name: &str) -> std::io::Result<Tls> {
        let tcp = TcpStream::connect(self.server.local_addr()).await?;
        tokio_rustls::TlsConnector::from(Arc::new(self.client.clone()))
            .connect(ServerName::try_from(name.to_owned()).unwrap(), tcp)
            .await
    }

    /// Opens the UI and reads its greeting.
    async fn open_ui(&self, name: &str) -> std::io::Result<Tls> {
        let mut s = self.dial(name).await?;
        let mut said = [0u8; 6];
        s.read_exact(&mut said).await?;
        assert_eq!(&said, b"the ui");
        Ok(s)
    }

    fn refused(&self) -> u64 {
        let stats = self.server.stats_handle();
        stats.ui_refused.load(Ordering::Relaxed)
    }
}

/// The status of one HTTP/1.1 request to the DoH side.
async fn doh_status(s: &mut Tls, host: &str) -> String {
    let req = format!("GET /dns-query HTTP/1.1\r\n{host}\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    s.flush().await.unwrap();
    let mut buf = [0u8; 1024];
    let n = s.read(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
    text.split(' ').nth(1).unwrap().to_owned()
}

// The server name decides, before a certificate and a protocol are chosen.
#[tokio::test]
async fn cld_931_the_server_name_says_whose_a_connection_is() {
    let dir = tempfile::tempdir().unwrap();
    let r = rig(dir.path(), |_| {});
    for name in [UI, LABEL] {
        let s = r.open_ui(name).await.unwrap();
        let conn = s.get_ref().1;
        assert_eq!(conn.alpn_protocol(), Some(&b"http/1.1"[..]));
        assert_eq!(conn.peer_certificates().unwrap()[0].as_ref(), r.ui_leaf);
        let local = s.get_ref().0.local_addr().unwrap();
        let served = r.ui.served.lock().unwrap().pop().unwrap();
        assert_eq!(served, (name.to_owned(), local), "the socket's own address");
    }
    let s = r.dial(DOH).await.unwrap();
    assert_eq!(s.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let leaf = s.get_ref().1.peer_certificates().unwrap()[0].to_vec();
    assert_ne!(leaf, r.ui_leaf);
    assert!(r.ui.served.lock().unwrap().is_empty());
    let stats = r.server.stats_handle();
    assert_eq!(stats.ui_connections.load(Ordering::Relaxed), 2);
    assert_eq!(
        (r.refused(), stats.tls_failed.load(Ordering::Relaxed)),
        (0, 0)
    );
}

// ADR-1185 point 6: `a_ui_name_never_reaches_doh`.
#[tokio::test]
async fn cld_931_a_ui_name_never_reaches_doh() {
    let dir = tempfile::tempdir().unwrap();
    let mut r = rig(dir.path(), |_| {});
    r.client.alpn_protocols = vec![b"http/1.1".to_vec()];
    for (host, status) in [
        (format!("Host: {UI}"), "421"),
        (format!("Host: {}.:443", LABEL.to_uppercase()), "421"),
        (format!("Host: {DOH}\r\nHost: {UI}"), "421"),
        // As today: no message in it.
        (format!("Host: {DOH}"), "400"),
        ("Host: sub.example.wrendns.net".to_owned(), "400"),
    ] {
        let mut s = r.dial(DOH).await.unwrap();
        assert_eq!(doh_status(&mut s, &host).await, status, "{host}");
    }
    // The same on a listener that doesn't pass the UI on, where the name gets the listener's own
    // certificate as before.
    let dir = tempfile::tempdir().unwrap();
    let mut off = rig(dir.path(), |c| c.ui = None);
    off.client.alpn_protocols = vec![b"http/1.1".to_vec()];
    assert!(off.dial(UI).await.is_err(), "not trusted for the name");
    let mut s = off.dial(DOH).await.unwrap();
    assert_eq!(doh_status(&mut s, &format!("Host: {UI}")).await, "421");
    assert!(off.ui.served.lock().unwrap().is_empty());
}

// ADR-1185 point 6: `an_address_outside_the_home_gets_no_ui`.
#[tokio::test]
async fn cld_931_an_address_outside_the_home_gets_no_ui() {
    let dir = tempfile::tempdir().unwrap();
    let r = rig(dir.path(), |_| {});
    r.ui.home.store(false, Ordering::Relaxed);
    // Closed with not one byte sent: no certificate and no alert.
    let mut tcp = TcpStream::connect(r.server.local_addr()).await.unwrap();
    let name = ServerName::try_from(UI).unwrap();
    let mut conn = rustls::ClientConnection::new(Arc::new(r.client.clone()), name).unwrap();
    let mut hello = Vec::new();
    conn.write_tls(&mut hello).unwrap();
    tcp.write_all(&hello).await.unwrap();
    let mut got = Vec::new();
    let _ = tcp.read_to_end(&mut got).await;
    assert!(got.is_empty(), "{got:?}");
    assert_eq!(r.refused(), 1);
    // DNS is served there as before, and a UI that is not up is closed the same way.
    r.dial(DOH).await.unwrap();
    r.ui.home.store(true, Ordering::Relaxed);
    r.ui.up.store(false, Ordering::Relaxed);
    assert!(r.dial(UI).await.is_err());
    assert_eq!(r.refused(), 2);
    assert!(r.ui.served.lock().unwrap().is_empty());
}

// ADR-1185 point 6: `browsers_take_no_place_from_dns`.
#[tokio::test]
async fn cld_931_browsers_take_no_place_from_dns() {
    let dir = tempfile::tempdir().unwrap();
    // DNS has room for two connections, and for two from one address.
    let r = rig(dir.path(), |c| {
        c.max_connections = 2;
        c.max_connections_per_address = 2;
    });
    let mut open = Vec::new();
    for _ in 0..UI_MAX_PER_ADDRESS {
        open.push(r.open_ui(UI).await.unwrap());
    }
    const { assert!(UI_MAX_PER_ADDRESS < UI_MAX_CONNECTIONS) };
    assert!(r.open_ui(UI).await.is_err(), "one address has its share");
    assert_eq!(r.refused(), 1);
    let dns = [r.dial(DOH).await.unwrap(), r.dial(DOH).await.unwrap()];
    drop(dns);
    // A place comes back when a page is closed.
    drop(open.pop());
    let mut again = r.open_ui(UI).await;
    for _ in 0..40 {
        if again.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
        again = r.open_ui(UI).await;
    }
    again.unwrap();
}

// A page that stays open doesn't hold up a listener that closes.
#[tokio::test]
async fn cld_931_an_open_page_does_not_hold_the_listener() {
    let dir = tempfile::tempdir().unwrap();
    let r = rig(dir.path(), |_| {});
    let _open = r.open_ui(UI).await.unwrap();
    let closed = tokio::time::timeout(Duration::from_secs(15), r.server.shutdown());
    closed.await.expect("within the grace");
}

// ADR-1185 point 7: `doh3_refuses_a_ui_name`.
#[tokio::test]
async fn cld_931_doh3_refuses_a_ui_name() {
    let dir = tempfile::tempdir().unwrap();
    let (names, mut client, _) = names(dir.path());
    client.alpn_protocols = vec![b"h3".to_vec()];
    let store = CertStore::load(fixture("b.crt"), fixture("b.key")).unwrap();
    let cfg = Doh3Config::new("127.0.0.1:0".parse().unwrap(), store.never_for(names));
    let server = Doh3Server::bind(&cfg, Arc::new(no_dns)).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(client).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    let dial = async |name| endpoint.connect(server.local_addr(), name).unwrap().await;
    assert!(dial(DOH).await.is_ok());
    for name in [UI, LABEL] {
        assert!(dial(name).await.is_err(), "{name}");
    }
    server.shutdown().await;
}
