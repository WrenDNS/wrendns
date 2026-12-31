// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 — the fake broker's transport (spec/14 §2.1, §2.2, §14.5): a TLS 1.3 server with
//! the private tunnel CA's leaf, client certificates required (and checked again on every
//! connection, with a deny list), no tickets and no session storage, the SNI and the negotiated
//! ALPN checked after the handshake, then `hyper`'s HTTP/2 **client** over the TLS stream, so that
//! the broker opens every stream. Tests drive the connection through [`BrokerConn`].

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::channel::{Channel, Sender};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::DistinguishedName;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{NoServerSessionStorage, ServerConfig, WebPkiClientVerifier};
use rustls::{CertificateError, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::LazyConfigAcceptor;

use super::pki::{TestCa, ids_of};
use super::wire::{Capture, Tap, Wire};
use crate::entitlement::EntitlementSet;
use crate::frame::{Decoder, encode};
use crate::proto::{Body, CertIds, TunnelFrame, frame};

/// What the fake broker saw of one connection.
#[derive(Debug, Clone, Default)]
pub struct ConnInfo {
    pub ids: Option<CertIds>,
    pub sni: Option<String>,
    pub alpn: Option<Vec<u8>>,
    pub suite: String,
    pub resumed: bool,
    /// The ClientHello carried a `pre_shared_key` extension (it must not).
    pub saw_psk: bool,
    /// The ClientHello carried an `early_data` extension (it must not).
    pub saw_early_data: bool,
    pub peer: Option<SocketAddr>,
}

/// How the fake broker terminates TLS.
#[derive(Clone)]
pub struct BrokerOpts {
    /// The tunnel CA (either key type) that issues the broker's leaf.
    pub tunnel_ca: Arc<Mutex<Arc<TestCa>>>,
    /// The CA that issued the nodes' client certificates.
    pub cloud_ca: Arc<TestCa>,
    /// The name of the broker's leaf, `tunnel.<suffix>`.
    pub host: String,
    /// Refuse a ClientHello without this `server_name` (§2.1).
    pub require_sni: bool,
    /// Check the negotiated ALPN after the handshake and close on a mismatch (§2.2).
    pub check_alpn: bool,
    /// Offer `wrendns-tunnel/1` in the ServerHello's ALPN (false: negotiate none).
    pub offer_alpn: bool,
    /// Send the CA certificate in the chain.
    pub send_ca: bool,
    /// The HTTP/2 window the broker grants each stream the node writes on (the control stream's
    /// answer included); a small value makes the broker a peer that reads slowly or not at all.
    pub stream_window: u32,
    /// Record every plaintext HTTP/2 byte of the connection in both directions (see
    /// [`BrokerConn::wire`]).
    pub capture: bool,
    /// Accept client certificates expired by up to 180 days (for renew-only tests, §4.1).
    pub accept_expired_grace: bool,
}

impl BrokerOpts {
    /// Standard options.
    #[must_use]
    pub fn new(tunnel_ca: Arc<TestCa>, cloud_ca: Arc<TestCa>, host: &str) -> Self {
        Self {
            tunnel_ca: Arc::new(Mutex::new(tunnel_ca)),
            cloud_ca,
            host: host.to_owned(),
            require_sni: true,
            check_alpn: true,
            offer_alpn: true,
            send_ca: true,
            stream_window: 256 * 1024,
            capture: false,
            accept_expired_grace: false,
        }
    }
}

/// The client verifier: the cloud CA's path validation, then the deny list, on every connection
/// (no resumption, so it always runs).
#[derive(Debug)]
struct Denying {
    inner: Arc<dyn ClientCertVerifier>,
    denied: Arc<Mutex<Vec<[u8; 8]>>>,
    accept_expired_grace: bool,
}

impl ClientCertVerifier for Denying {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let ok = match self
            .inner
            .verify_client_cert(end_entity, intermediates, now)
        {
            Ok(v) => v,
            Err(rustls::Error::InvalidCertificate(
                CertificateError::Expired | CertificateError::ExpiredContext { .. },
            )) if self.accept_expired_grace => {
                const GRACE_SECS: i64 = 180 * 86_400;
                let Ok((_, cert)) = x509_parser::parse_x509_certificate(end_entity) else {
                    return Err(rustls::Error::InvalidCertificate(CertificateError::Expired));
                };
                let not_after = cert.validity().not_after.timestamp();
                let now_s = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
                if now_s < not_after || now_s.saturating_sub(not_after) > GRACE_SECS {
                    return Err(rustls::Error::InvalidCertificate(CertificateError::Expired));
                }
                let check_at = UnixTime::since_unix_epoch(Duration::from_secs(
                    u64::try_from(not_after.saturating_sub(1)).unwrap_or(0),
                ));
                self.inner
                    .verify_client_cert(end_entity, intermediates, check_at)?
            }
            Err(e) => return Err(e),
        };
        if let Some(ids) = ids_of(end_entity) {
            if self.denied.lock().is_ok_and(|d| d.contains(&ids.node_id)) {
                return Err(rustls::Error::InvalidCertificate(CertificateError::Revoked));
            }
        }
        Ok(ok)
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(m, c, d)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

pub type ReqBody = BoxBody<Bytes, Infallible>;

/// A listening fake broker.
#[derive(Debug)]
pub struct FakeBroker {
    pub addr: SocketAddr,
    /// The CA the broker's chain is issued by now (tests change it to roll the key over).
    pub tunnel_ca: Arc<Mutex<Arc<TestCa>>>,
    conns: mpsc::UnboundedReceiver<BrokerConn>,
    /// Node IDs whose certificates are denied (`certificate_revoked` at the next handshake).
    pub denied: Arc<Mutex<Vec<[u8; 8]>>>,
    /// Connections the fake closed itself, and why.
    pub log: Arc<Mutex<Vec<String>>>,
}

impl FakeBroker {
    /// Listens on a free local port.
    pub async fn start(opts: BrokerOpts) -> Self {
        Self::start_on("127.0.0.1:0", opts).await
    }

    /// Listens on `bind` (for example `0.0.0.0:8445` inside the 3-node e2e compose harness).
    pub async fn start_on(bind: &str, opts: BrokerOpts) -> Self {
        let listener = TcpListener::bind(bind).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let denied = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::new(Mutex::new(Vec::new()));
        let tunnel_ca = Arc::clone(&opts.tunnel_ca);
        let (tx, conns) = mpsc::unbounded_channel();
        let (d, l) = (Arc::clone(&denied), Arc::clone(&log));
        tokio::spawn(async move {
            while let Ok((tcp, peer)) = listener.accept().await {
                let (opts, d, l, tx) = (opts.clone(), Arc::clone(&d), Arc::clone(&l), tx.clone());
                tokio::spawn(async move {
                    if let Some(c) = serve_tls(tcp, peer, &opts, d, &l).await {
                        let _ = tx.send(c);
                    }
                });
            }
        });
        Self {
            addr,
            tunnel_ca,
            conns,
            denied,
            log,
        }
    }

    /// The next connection whose TLS handshake and checks passed.
    pub async fn accept(&mut self) -> BrokerConn {
        self.accept_within(Duration::from_secs(10))
            .await
            .expect("no connection")
    }

    /// As [`FakeBroker::accept`] with a limit.
    pub async fn accept_within(&mut self, d: Duration) -> Option<BrokerConn> {
        tokio::time::timeout(d, self.conns.recv())
            .await
            .ok()
            .flatten()
    }

    /// Whether the fake logged `what` (for example `no_sni`, `alpn_rejected`).
    #[must_use]
    pub fn logged(&self, what: &str) -> bool {
        self.log
            .lock()
            .is_ok_and(|l| l.iter().any(|x| x.starts_with(what)))
    }
}

/// Reads the ClientHello from the front of the socket without consuming it and looks for the
/// extensions a node must not send (§2.1: no pre-shared key, no early data).
async fn peek_client_hello(tcp: &tokio::net::TcpStream) -> (bool, bool) {
    let mut buf = vec![0u8; 4096];
    for _ in 0..50 {
        let Ok(n) = tcp.peek(&mut buf).await else {
            return (false, false);
        };
        if n >= 5 {
            let rec = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
            if n >= 5 + rec || n == buf.len() {
                return scan_extensions(&buf[..n]);
            }
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    (false, false)
}

fn scan_extensions(b: &[u8]) -> (bool, bool) {
    let (mut psk, mut early) = (false, false);
    let mut p = 5 + 4 + 2 + 32; // record, handshake header, version, random
    let rd8 = |p: usize| b.get(p).copied().map(usize::from);
    let rd16 =
        |p: usize| Some(usize::from(b.get(p).copied()?) << 8 | usize::from(b.get(p + 1).copied()?));
    let Some(sid) = rd8(p) else {
        return (false, false);
    };
    p += 1 + sid;
    let Some(cs) = rd16(p) else {
        return (false, false);
    };
    p += 2 + cs;
    let Some(cm) = rd8(p) else {
        return (false, false);
    };
    p += 1 + cm;
    let Some(el) = rd16(p) else {
        return (false, false);
    };
    p += 2;
    let end = (p + el).min(b.len());
    while p + 4 <= end {
        let (Some(t), Some(l)) = (rd16(p), rd16(p + 2)) else {
            break;
        };
        match t {
            0x0029 => psk = true,
            0x002a => early = true,
            _ => {}
        }
        p += 4 + l;
    }
    (psk, early)
}

async fn serve_tls(
    tcp: tokio::net::TcpStream,
    peer: SocketAddr,
    o: &BrokerOpts,
    denied: Arc<Mutex<Vec<[u8; 8]>>>,
    log: &Arc<Mutex<Vec<String>>>,
) -> Option<BrokerConn> {
    let note = |s: String| {
        if let Ok(mut l) = log.lock() {
            l.push(s);
        }
    };
    let (psk, early) = peek_client_hello(&tcp).await;
    // The tunnel's TLS: 1.3 only, with the suite order of the client followed.
    let mut roots = RootCertStore::empty();
    roots.add(o.cloud_ca.cert.clone()).ok()?;
    let provider = crate::tls::provider(true);
    let inner = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
        .build()
        .ok()?;
    let ca = o.tunnel_ca.lock().ok()?.clone();
    let (leaf, key): (CertificateDer<'static>, PrivateKeyDer<'static>) = ca.server_leaf(&o.host);
    let mut chain = vec![leaf];
    if o.send_ca {
        chain.push(ca.cert.clone());
    }
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .ok()?
        .with_client_cert_verifier(Arc::new(Denying {
            inner,
            denied,
            accept_expired_grace: o.accept_expired_grace,
        }))
        .with_single_cert(chain, key)
        .ok()?;
    if o.offer_alpn {
        cfg.alpn_protocols = vec![crate::tls::ALPN.to_vec()];
    }
    // The broker follows the client's order (C1), set explicitly; no tickets, no session store.
    cfg.ignore_client_order = false;
    cfg.send_tls13_tickets = 0;
    cfg.session_storage = Arc::new(NoServerSessionStorage {});
    cfg.max_early_data_size = 0;

    let start = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp)
        .await
        .ok()?;
    let sni = start.client_hello().server_name().map(str::to_owned);
    if o.require_sni
        && sni.as_deref().map(str::to_ascii_lowercase) != Some(o.host.to_ascii_lowercase())
    {
        // A ClientHello without `tunnel.<suffix>` never reaches the tunnel's TLS configuration.
        note(format!("no_sni:{sni:?}"));
        return None;
    }
    let mut tls = match start.into_stream(Arc::new(cfg)).await {
        Ok(t) => t,
        Err(e) => {
            note(format!("handshake_failed:{e}"));
            return None;
        }
    };
    let (alpn, suite, resumed, ids) = {
        let c = tls.get_ref().1;
        (
            c.alpn_protocol().map(<[u8]>::to_vec),
            c.negotiated_cipher_suite()
                .map(crate::tls::suite_name)
                .unwrap_or_default(),
            matches!(c.handshake_kind(), Some(rustls::HandshakeKind::Resumed)),
            c.peer_certificates()
                .and_then(|p| p.first())
                .and_then(ids_of),
        )
    };
    if o.check_alpn && alpn.as_deref() != Some(crate::tls::ALPN) {
        // Before any HTTP/2 byte: close_notify and nothing routed (§2.2).
        note("alpn_rejected".into());
        let _ = tls.shutdown().await;
        return None;
    }
    let info = ConnInfo {
        ids,
        sni,
        alpn,
        suite,
        resumed,
        saw_psk: psk,
        saw_early_data: early,
        peer: Some(peer),
    };
    let wire = o.capture.then(Capture::default);
    let (send, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        .initial_stream_window_size(o.stream_window)
        .initial_connection_window_size(4 * 1024 * 1024)
        .handshake::<_, ReqBody>(TokioIo::new(Tap::new(tls, wire.clone())))
        .await
        .ok()?;
    let driver = tokio::spawn(async move { conn.await.map_err(|e| e.to_string()) });
    Some(BrokerConn {
        info,
        send,
        driver,
        wire,
    })
}

/// One tunnel connection, from the broker's side: it opens every stream.
#[derive(Debug)]
pub struct BrokerConn {
    pub info: ConnInfo,
    send: SendRequest<ReqBody>,
    pub driver: tokio::task::JoinHandle<Result<(), String>>,
    wire: Option<Capture>,
}

fn req(method: Method, path: &str, body: ReqBody) -> Request<ReqBody> {
    Request::builder()
        .method(method)
        .uri(format!("https://tunnel.wrendns.net{path}"))
        .body(body)
        .expect("request")
}

fn full(b: Vec<u8>) -> ReqBody {
    Full::new(Bytes::from(b)).boxed()
}

impl BrokerConn {
    /// A snapshot of every plaintext byte of the connection so far (needs
    /// [`BrokerOpts::capture`]).
    #[must_use]
    pub fn wire(&self) -> Wire {
        self.wire
            .as_ref()
            .and_then(|w| w.lock().ok().map(|g| g.clone()))
            .expect("the fake broker was started with capture on")
    }

    /// How many plaintext bytes have crossed so far, `(from the node, to the node)`.
    #[must_use]
    pub fn wire_len(&self) -> (usize, usize) {
        self.wire
            .as_ref()
            .and_then(|w| w.lock().ok().map(|g| (g.from_node.len(), g.to_node.len())))
            .expect("the fake broker was started with capture on")
    }

    /// Opens the control stream (`POST /tunnel/v1/control`).
    pub async fn open_control(&mut self) -> Control {
        self.try_open_control().await.expect("control response")
    }

    /// As [`BrokerConn::open_control`], for a dial that the node may already have given up.
    pub async fn try_open_control(&mut self) -> Result<Control, hyper::Error> {
        let (tx, body) = Channel::<Bytes, Infallible>::new(16);
        let fut = self
            .send
            .send_request(req(Method::POST, "/tunnel/v1/control", body.boxed()));
        let resp = tokio::time::timeout(Duration::from_secs(10), fut)
            .await
            .expect("control response in time")?;
        Ok(Control {
            status: resp.status(),
            tx: Some(tx),
            body: resp.into_body(),
            dec: Decoder::new(),
            acks: 0,
            entitlement_requests: 0,
        })
    }

    /// Opens a relayed stream: the PROXY header, then `first` caller bytes. Returns once the
    /// node's response headers have arrived.
    pub async fn relay(&mut self, header: Vec<u8>, first: &[u8]) -> Relay {
        let (mut tx, body) = Channel::<Bytes, Infallible>::new(16);
        let fut = self
            .send
            .send_request(req(Method::POST, "/tunnel/v1/relay", body.boxed()));
        let handle = tokio::spawn(fut);
        let mut data = header;
        data.extend_from_slice(first);
        let _ = tx.send_data(Bytes::from(data)).await;
        Relay::from(handle, tx).await
    }

    /// Opens a relayed stream without waiting for the response (connect and drop tests).
    pub fn relay_nowait(
        &mut self,
        header: Vec<u8>,
    ) -> (
        Sender<Bytes, Infallible>,
        tokio::task::JoinHandle<Result<http::Response<Incoming>, hyper::Error>>,
    ) {
        let (tx, body) = Channel::<Bytes, Infallible>::new(16);
        let fut = self
            .send
            .send_request(req(Method::POST, "/tunnel/v1/relay", body.boxed()));
        let handle = tokio::spawn(fut);
        let mut t2 = tx;
        let _ = t2.try_send(http_body::Frame::data(Bytes::from(header)));
        (t2, handle)
    }

    /// `PUT /tunnel/v1/blob/<hash>`; returns the status and the `wrendns-reason` header.
    pub async fn blob_put(
        &mut self,
        hash_hex: &str,
        body: Vec<u8>,
    ) -> (StatusCode, Option<String>) {
        let r = req(
            Method::PUT,
            &format!("/tunnel/v1/blob/{hash_hex}"),
            full(body),
        );
        match self.send.send_request(r).await {
            Ok(resp) => {
                let reason = resp
                    .headers()
                    .get("wrendns-reason")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                (resp.status(), reason)
            }
            Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, Some("reset".into())),
        }
    }

    /// A `PUT` whose body is streamed by the caller (stalls, resets).
    pub async fn blob_put_stream(
        &mut self,
        hash_hex: &str,
    ) -> (
        Sender<Bytes, Infallible>,
        tokio::task::JoinHandle<Result<http::Response<Incoming>, hyper::Error>>,
    ) {
        let (tx, body) = Channel::<Bytes, Infallible>::new(16);
        let fut = self.send.send_request(req(
            Method::PUT,
            &format!("/tunnel/v1/blob/{hash_hex}"),
            body.boxed(),
        ));
        (tx, tokio::spawn(fut))
    }

    /// `GET /tunnel/v1/blob/<hash>`; returns the status, the reason header and the body.
    pub async fn blob_get(&mut self, hash_hex: &str) -> (StatusCode, Option<String>, Vec<u8>) {
        let r = req(
            Method::GET,
            &format!("/tunnel/v1/blob/{hash_hex}"),
            full(vec![]),
        );
        match self.send.send_request(r).await {
            Ok(resp) => {
                let reason = resp
                    .headers()
                    .get("wrendns-reason")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let status = resp.status();
                let body = resp
                    .into_body()
                    .collect()
                    .await
                    .map(|c| c.to_bytes().to_vec())
                    .unwrap_or_default();
                (status, reason, body)
            }
            Err(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("reset".into()),
                vec![],
            ),
        }
    }

    /// `GET /tunnel/v1/blob/<hash>` with the body left to the caller, to read as it comes.
    pub async fn blob_get_open(&mut self, hash_hex: &str) -> Option<Incoming> {
        let path = format!("/tunnel/v1/blob/{hash_hex}");
        let r = req(Method::GET, &path, full(vec![]));
        let resp = self.send.send_request(r).await.ok()?;
        (resp.status() == StatusCode::OK).then(|| resp.into_body())
    }

    /// Opens a stream of any method and path (a stream after a `Close`, an unknown path).
    pub async fn raw(&mut self, method: Method, path: &str) -> Result<StatusCode, String> {
        let r = req(method, path, full(vec![]));
        self.send
            .send_request(r)
            .await
            .map(|r| r.status())
            .map_err(|e| e.to_string())
    }

    /// Opens a relayed-stream request and reports how it ended: the status, or the HTTP/2 reason
    /// the stream was reset with (`REFUSED_STREAM` for a stream above the node's boundary).
    pub async fn raw_h2(
        &mut self,
        method: Method,
        path: &str,
    ) -> Result<StatusCode, Option<h2::Reason>> {
        let r = req(method, path, full(vec![]));
        match self.send.send_request(r).await {
            Ok(resp) => Ok(resp.status()),
            Err(e) => {
                let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(&e);
                while let Some(x) = cur {
                    if let Some(h) = x.downcast_ref::<h2::Error>() {
                        return Err(h.reason());
                    }
                    cur = x.source();
                }
                eprintln!("raw_h2 error without an h2 reason: {e:?}");
                Err(None)
            }
        }
    }

    /// Whether the HTTP/2 connection is still up.
    #[must_use]
    pub fn is_up(&self) -> bool {
        !self.driver.is_finished() && !self.send.is_closed()
    }
}

/// The control stream from the broker's side.
#[derive(Debug)]
pub struct Control {
    pub status: StatusCode,
    tx: Option<Sender<Bytes, Infallible>>,
    body: Incoming,
    dec: Decoder,
    /// How many acknowledgements were sent: compare with the node's `Snapshot::acks`.
    pub acks: u64,
    /// REQ: CLD-912 — how many `EntitlementRequest` frames this stream has carried.
    pub entitlement_requests: u64,
}

impl Control {
    /// Sends a frame.
    pub async fn send(&mut self, f: &TunnelFrame) {
        if matches!(f.body, Some(Body::HeartbeatAck(_))) {
            self.acks += 1;
        }
        self.send_raw(encode(f)).await;
    }

    /// Sends raw bytes (bad frames, wrong lengths).
    pub async fn send_raw(&mut self, b: Vec<u8>) {
        if let Some(tx) = self.tx.as_mut() {
            let _ = tx.send_data(Bytes::from(b)).await;
        }
    }

    /// Ends the broker's half of the control stream.
    pub fn end(&mut self) {
        self.tx = None;
    }

    /// REQ: CLD-912 (§6.9) — waits for the next `EntitlementRequest`, passing over other frames,
    /// and answers it with `set`. Gives back the request's ID; `None` when the stream ended.
    pub async fn answer_entitlements(&mut self, mut set: EntitlementSet) -> Option<Vec<u8>> {
        loop {
            if let Some(Body::EntitlementRequest(r)) = self.recv().await?.body {
                set.request_id.clone_from(&r.request_id);
                self.send(&frame(Body::EntitlementSet(set))).await;
                return Some(r.request_id);
            }
        }
    }

    /// REQ: CLD-912 — sends a set unasked, after a change.
    pub async fn push_entitlements(&mut self, mut set: EntitlementSet) {
        set.request_id.clear();
        self.send(&frame(Body::EntitlementSet(set))).await;
    }

    /// The next frame from the node; `None` when its half ended or the stream was reset.
    pub async fn recv(&mut self) -> Option<TunnelFrame> {
        loop {
            match self.dec.next::<TunnelFrame>() {
                Ok(Some(f)) => {
                    if matches!(f.body, Some(Body::EntitlementRequest(_))) {
                        self.entitlement_requests += 1;
                    }
                    return Some(f);
                }
                Ok(None) => {}
                Err(_) => return None,
            }
            match self.body.frame().await? {
                Ok(f) => {
                    if let Ok(d) = f.into_data() {
                        self.dec.push(&d);
                    }
                }
                Err(_) => return None,
            }
        }
    }

    /// As [`Control::recv`] with a limit: `Err(())` on a timeout.
    pub async fn recv_within(&mut self, d: Duration) -> Result<Option<TunnelFrame>, ()> {
        tokio::time::timeout(d, self.recv()).await.map_err(|_| ())
    }
}

/// A relayed stream from the broker's side.
#[derive(Debug)]
pub struct Relay {
    pub status: StatusCode,
    pub reason: Option<String>,
    pub detail: Option<String>,
    pub tx: Option<Sender<Bytes, Infallible>>,
    pub body: Option<Incoming>,
    buf: Vec<u8>,
    /// The stream was reset (the response body ended with an error).
    pub reset: bool,
}

impl Relay {
    async fn from(
        h: tokio::task::JoinHandle<Result<http::Response<Incoming>, hyper::Error>>,
        tx: Sender<Bytes, Infallible>,
    ) -> Self {
        let r = tokio::time::timeout(Duration::from_secs(10), h).await;
        match r {
            Ok(Ok(Ok(resp))) => {
                let hdr = |n: &str| {
                    resp.headers()
                        .get(n)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned)
                };
                Self {
                    status: resp.status(),
                    reason: hdr("wrendns-reason"),
                    detail: hdr("wrendns-detail"),
                    tx: Some(tx),
                    body: Some(resp.into_body()),
                    buf: vec![],
                    reset: false,
                }
            }
            _ => Self {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                reason: Some("reset".into()),
                detail: None,
                tx: None,
                body: None,
                buf: vec![],
                reset: true,
            },
        }
    }

    /// Sends caller bytes.
    pub async fn send(&mut self, b: &[u8]) {
        if let Some(tx) = self.tx.as_mut() {
            let _ = tx.send_data(Bytes::copy_from_slice(b)).await;
        }
    }

    /// Abandons the stream after the response headers: drops the response body, so the HTTP/2
    /// client writes `RST_STREAM(CANCEL)` (§2.2), and the caller's half with it.
    pub fn reset(&mut self) {
        self.body = None;
        self.tx = None;
    }

    /// Ends the caller's half cleanly (an empty `DATA` with `END_STREAM`).
    pub fn finish(&mut self) {
        self.tx = None;
    }

    /// Reads exactly `n` bytes of the node's reply, or what arrives before the stream ends
    /// (`reset` is set when it ended with an error).
    pub async fn read(&mut self, n: usize) -> Vec<u8> {
        while self.buf.len() < n {
            let Some(b) = self.body.as_mut() else { break };
            match tokio::time::timeout(Duration::from_secs(5), b.frame()).await {
                Ok(Some(Ok(f))) => {
                    if let Ok(d) = f.into_data() {
                        self.buf.extend_from_slice(&d);
                    }
                }
                Ok(Some(Err(_))) => {
                    self.reset = true;
                    break;
                }
                _ => break,
            }
        }
        let k = n.min(self.buf.len());
        self.buf.drain(..k).collect()
    }

    /// Waits until the node's side ends; returns whether it was a reset.
    pub async fn wait_end(&mut self) -> bool {
        loop {
            let Some(b) = self.body.as_mut() else {
                return self.reset;
            };
            match tokio::time::timeout(Duration::from_secs(5), b.frame()).await {
                Ok(Some(Ok(_))) => {}
                Ok(Some(Err(_))) => {
                    self.reset = true;
                    return true;
                }
                _ => return self.reset,
            }
        }
    }

    /// Bridges this relayed stream into an in-memory [`tokio::io::DuplexStream`] so tests can run
    /// real TLS / HTTPS / DoT / DoH clients over the fake broker's HTTP/2 relay.
    #[must_use]
    pub fn into_duplex(mut self) -> tokio::io::DuplexStream {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (client, bridge) = tokio::io::duplex(64 * 1024);
        let (mut br_rd, mut br_wr) = tokio::io::split(bridge);
        let mut tx = self.tx.take();
        let mut body = self.body.take();
        let prefix = std::mem::take(&mut self.buf);
        tokio::spawn(async move {
            let Some(tx) = tx.as_mut() else { return };
            let mut buf = [0u8; 8192];
            loop {
                match br_rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx
                            .send_data(Bytes::copy_from_slice(&buf[..n]))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });
        tokio::spawn(async move {
            if !prefix.is_empty() && br_wr.write_all(&prefix).await.is_err() {
                return;
            }
            if let Some(b) = body.as_mut() {
                while let Some(Ok(frame)) = b.frame().await {
                    if let Ok(data) = frame.into_data()
                        && br_wr.write_all(&data).await.is_err()
                    {
                        break;
                    }
                }
            }
            let _ = br_wr.shutdown().await;
        });
        client
    }
}
