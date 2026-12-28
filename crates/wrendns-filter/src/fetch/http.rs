//! Minimal HTTP/1.1 GET client for list downloads: rustls, conditional requests, redirects,
//! and a hard body-size cap. One connection per request (lists refresh daily; pooling would
//! only hold sockets open).

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{
    ACCEPT_ENCODING, AUTHORIZATION, ETAG, HOST, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE,
    LAST_MODIFIED, LOCATION, RANGE, USER_AGENT,
};
use http::{HeaderValue, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const MAX_REDIRECTS: usize = 5;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Resolves list hostnames. The binary supplies one that never loops through our own
/// listeners (UPS-009 bootstrap rules); tests supply fixed answers.
pub trait Resolve: Send + Sync + 'static {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>>;
}

/// The OS resolver (`getaddrinfo` / musl's `/etc/resolv.conf` reader).
#[derive(Debug, Default)]
pub struct SystemResolver;

impl Resolve for SystemResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>> {
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host, 0))
                .await
                .map_err(|e| format!("cannot resolve {host}: {e}"))?;
            Ok(addrs.map(|a| a.ip()).collect())
        })
    }
}

/// Validators from the previous download.
#[derive(Debug, Default, Clone)]
pub struct Conditional {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    /// REQ: OBS-902 (T26.9) - resume a download: ask for `bytes=N-`, with the validator above as
    /// `If-Range` (so a changed file comes back whole, as a 200). It needs a validator: without
    /// one the request is sent whole, and the conditional headers are not sent with a range.
    pub range_from: Option<u64>,
}

/// REQ: OBS-902, OPS-014 (T26.11) - HTTP Basic credentials for a single origin (never forwarded
/// across a cross-origin redirect, never printed by `Debug`, never quoted in errors).
#[derive(Clone, Copy)]
pub struct BasicAuth<'a> {
    pub user: &'a str,
    pub pass: &'a str,
}

impl std::fmt::Debug for BasicAuth<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BasicAuth")
            .field("user", &self.user)
            .field("pass", &"<redacted>")
            .finish()
    }
}

#[derive(Debug)]
pub enum Response {
    /// 304: the stored copy is current.
    NotModified,
    /// 200 with the full body.
    Body {
        data: Vec<u8>,
        etag: Option<String>,
        last_modified: Option<String>,
    },
}

/// REQ: FLT-901 (T24.29, design 2.4) — where a response body goes as it arrives: a list too big
/// to hold in memory is written to disk piece by piece instead of being collected first.
pub trait BodySink: Send {
    /// REQ: OBS-902 (T26.9) - the response is a success and its body is about to start: how long
    /// the whole file is (from `Content-Length`, or `Content-Range` for a 206) and where this
    /// body starts. An `Err` ends the request before a byte is read, so a caller can refuse a
    /// file by its size. The default accepts everything.
    fn begin(&mut self, info: &BodyInfo) -> Result<(), String> {
        let _ = info;
        Ok(())
    }
    /// A body starts (again: a retry or a redirect): forget anything received so far.
    fn reset(&mut self) -> Result<(), String>;
    /// The next piece of the body.
    fn chunk(&mut self, data: &[u8]) -> Result<(), String>;
}

/// What a success response says about its body (see [`BodySink::begin`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyInfo {
    /// The whole file's length, when the response says.
    pub total: Option<u64>,
    /// Where this body starts: 0 for a 200, the range's start for a 206.
    pub start: u64,
    /// The response's `ETag` and `Last-Modified`, to resume with later.
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

/// What a streamed GET came back with (the body went to the sink).
#[derive(Debug)]
pub enum Streamed {
    /// 304: the stored copy is current.
    NotModified,
    /// 200: the whole body is in the sink.
    Body {
        etag: Option<String>,
        last_modified: Option<String>,
    },
    /// 206: the body continues from `start` and was appended to the sink (not reset).
    Partial {
        etag: Option<String>,
        last_modified: Option<String>,
        start: u64,
        total: Option<u64>,
    },
}

/// Collects a body in memory.
struct VecSink(Vec<u8>);

impl BodySink for VecSink {
    fn reset(&mut self) -> Result<(), String> {
        self.0.clear();
        Ok(())
    }
    fn chunk(&mut self, data: &[u8]) -> Result<(), String> {
        self.0.extend_from_slice(data);
        Ok(())
    }
}

/// A failed attempt, and whether trying again might help.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpError {
    pub message: String,
    pub retryable: bool,
}

impl HttpError {
    fn retry(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retryable: true,
        }
    }
    fn fatal(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retryable: false,
        }
    }
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("user_agent", &self.user_agent)
            .finish_non_exhaustive()
    }
}

/// HTTP client settings shared by all downloads.
#[derive(Clone)]
pub struct Client {
    tls: TlsConnector,
    /// The same trust, offering HTTP/2 ([`Client::request_h2`]).
    tls_h2: TlsConnector,
    resolver: Arc<dyn Resolve>,
    user_agent: String,
    /// Whether link-local and cloud-metadata addresses may be fetched ([`Client::allow_link_local`]).
    link_local: bool,
    /// The name the server's certificate is checked against, instead of the URL's host
    /// ([`Client::with_server_name`]).
    server_name: Option<String>,
}

/// REQ: API-002, AGT-009 (review 06 q5) — addresses no list or integration needs and a
/// fetcher that takes URLs from an API mustn't reach: link-local (169.254.0.0/16, `fe80::/10`,
/// where cloud instances serve their metadata and credentials) and AWS's IPv6 metadata address.
pub(super) fn link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.to_ipv4_mapped().is_some_and(|v4| v4.is_link_local())
                || v6.segments()[0] & 0xffc0 == 0xfe80
                || v6 == std::net::Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)
        }
    }
}

/// REQ: OBS-010, API-002 (ADR-255) — whether `ip` is of the class a fetcher or a mail client
/// that takes its host from the configuration or an API doesn't connect to (the one [`Client`]
/// refuses unless `allow_link_local`): link-local, and the cloud metadata address. Loopback and
/// private ranges are not in it.
#[must_use]
pub fn is_link_local_or_metadata(ip: IpAddr) -> bool {
    link_local(ip)
}

impl Client {
    /// The client for the TLS configuration `cfg` (ALPN `http/1.1`); the HTTP/2 connector
    /// ([`Client::request_h2`]) is the same configuration offering `h2`.
    fn assemble(cfg: ClientConfig, resolver: Arc<dyn Resolve>) -> Self {
        let mut h2 = cfg.clone();
        h2.alpn_protocols = vec![b"h2".to_vec()];
        Self {
            tls: TlsConnector::from(Arc::new(cfg)),
            tls_h2: TlsConnector::from(Arc::new(h2)),
            resolver,
            user_agent: format!(
                "WrenDNS/{} (+https://github.com/nbacheller/wrendns)",
                env!("CARGO_PKG_VERSION")
            ),
            link_local: false,
            server_name: None,
        }
    }

    /// Trusts the built-in Mozilla roots (no CA files needed in a scratch image) plus
    /// `extra_roots` (private list servers, tests).
    pub fn new(
        resolver: Arc<dyn Resolve>,
        extra_roots: &[CertificateDer<'static>],
    ) -> Result<Self, String> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for der in extra_roots {
            roots.add(der.clone()).map_err(|e| e.to_string())?;
        }
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self::assemble(cfg, resolver))
    }

    /// Allows fetching from link-local addresses (refused by default: see [`link_local`]),
    /// for a list hosted on such an address (`[filter] allow_link_local_urls`).
    #[must_use]
    pub fn allow_link_local(mut self, allow: bool) -> Self {
        self.link_local = allow;
        self
    }

    /// REQ: T8.2 — checks the server's certificate against `name` instead of the URL's host
    /// (also sent as SNI), for every request this client makes. A UniFi console's
    /// self-signed certificate names `unifi.local`, never its address: with this and the
    /// certificate as `tls_ca`, it's verified while connecting by address.
    #[must_use]
    pub fn with_server_name(mut self, name: Option<&str>) -> Self {
        self.server_name = name.map(str::to_owned);
        self
    }

    /// The TLS name for a connection to `bare_host`.
    fn tls_name(&self, bare_host: &str) -> Result<ServerName<'static>, HttpError> {
        let name = self.server_name.as_deref().unwrap_or(bare_host);
        ServerName::try_from(name.to_owned())
            .map_err(|e| HttpError::fatal(format!("invalid TLS name {name}: {e}")))
    }

    /// A client that also trusts the certificates in the PEM file at `path` (a self-signed
    /// router console, a private CA).
    pub fn with_ca_file(resolver: Arc<dyn Resolve>, path: &str) -> Result<Self, String> {
        use rustls::pki_types::pem::PemObject;
        let roots = CertificateDer::pem_file_iter(path)
            .map_err(|e| format!("{path}: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{path}: {e}"))?;
        Self::new(resolver, &roots)
    }

    /// REQ: OBS-006 (T41.2) — a client that trusts the built-in public roots and, in addition, the
    /// certificates in `pem` (a collector's private CA); without `pem` it is [`Client::new`]. A
    /// text with no certificate in it is an error, so a wrong file never means "no extra trust"
    /// silently. Errors name no key material.
    pub fn with_extra_ca_pem(
        resolver: Arc<dyn Resolve>,
        pem: Option<&str>,
    ) -> Result<Self, String> {
        use rustls::pki_types::pem::PemObject;
        let Some(pem) = pem else {
            return Self::new(resolver, &[]);
        };
        let roots = CertificateDer::pem_slice_iter(pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("the CA PEM: {e}"))?;
        if roots.is_empty() {
            return Err("the CA PEM holds no certificate".to_owned());
        }
        Self::new(resolver, &roots)
    }

    /// REQ: API-016 (T23.7, ADR-120) — a client that trusts only the certificates in `pem`
    /// (a router console's own certificate, or its private CA), not the built-in public roots:
    /// a certificate from a public CA is then refused for a console. Errors name no key material.
    pub fn with_ca_pem(resolver: Arc<dyn Resolve>, pem: &str) -> Result<Self, String> {
        use rustls::pki_types::pem::PemObject;
        let roots = CertificateDer::pem_slice_iter(pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("the certificate PEM: {e}"))?;
        if roots.is_empty() {
            return Err("the certificate PEM holds no certificate".to_owned());
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut store = RootCertStore::empty();
        for der in roots {
            store
                .add(der)
                .map_err(|e| format!("the certificate PEM: {e}"))?;
        }
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(store)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self::assemble(cfg, resolver))
    }

    /// A client that skips certificate verification (signatures are still checked, so the
    /// handshake is sound, but not the server's identity): only for the explicit
    /// `tls_insecure_skip_verify` of router integrations with self-signed consoles.
    pub fn insecure(resolver: Arc<dyn Resolve>) -> Result<Self, String> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self::assemble(cfg, resolver))
    }

    /// GETs `url`, following up to 5 redirects (never from https to http), and fails once
    /// the body exceeds `max_bytes`. The caller applies the overall timeout.
    pub async fn get(
        &self,
        url: &str,
        cond: &Conditional,
        max_bytes: u64,
    ) -> Result<Response, HttpError> {
        self.get_auth(url, cond, max_bytes, None).await
    }

    /// Like [`Self::get`], with optional HTTP Basic Auth sent only to the initial origin (and
    /// permanently stripped on the first cross-origin redirect).
    pub async fn get_auth(
        &self,
        url: &str,
        cond: &Conditional,
        max_bytes: u64,
        auth: Option<BasicAuth<'_>>,
    ) -> Result<Response, HttpError> {
        let mut sink = VecSink(Vec::new());
        match self
            .get_into_auth(url, cond, max_bytes, &mut sink, auth)
            .await?
        {
            Streamed::NotModified => Ok(Response::NotModified),
            Streamed::Body {
                etag,
                last_modified,
            } => Ok(Response::Body {
                data: sink.0,
                etag,
                last_modified,
            }),
            // A whole-body read never asks for a range.
            Streamed::Partial { .. } => Err(HttpError::fatal("unexpected partial response")),
        }
    }

    /// Like [`Self::get`], but the body goes to `sink` as it arrives, so nothing the size of the
    /// list is held here (REQ: FLT-901, design 2.4). The sink is reset when a body starts again
    /// after a redirect; a failed attempt leaves it to the caller's next call.
    pub async fn get_into(
        &self,
        url: &str,
        cond: &Conditional,
        max_bytes: u64,
        sink: &mut dyn BodySink,
    ) -> Result<Streamed, HttpError> {
        self.get_into_auth(url, cond, max_bytes, sink, None).await
    }

    /// Like [`Self::get_into`], with optional HTTP Basic Auth sent only to the initial origin.
    /// Any cross-origin redirect permanently clears the `Authorization` header (REQ: OBS-902,
    /// OPS-014, T26.11).
    pub async fn get_into_auth(
        &self,
        url: &str,
        cond: &Conditional,
        max_bytes: u64,
        sink: &mut dyn BodySink,
        auth: Option<BasicAuth<'_>>,
    ) -> Result<Streamed, HttpError> {
        let mut uri: Uri = url
            .parse()
            .map_err(|e| HttpError::fatal(format!("invalid URL: {e}")))?;
        let origin = uri_origin(&uri);
        let mut auth_header = auth.map(basic_auth_header).transpose()?;
        for _ in 0..=MAX_REDIRECTS {
            if uri_origin(&uri) != origin {
                auth_header = None;
            }
            match self
                .get_once(&uri, cond, max_bytes, sink, auth_header.as_ref())
                .await?
            {
                Step::Done(r) => return Ok(r),
                Step::Redirect(location) => {
                    let next = resolve_location(&uri, &location)?;
                    if uri.scheme_str() == Some("https") && next.scheme_str() != Some("https") {
                        return Err(HttpError::fatal(format!(
                            "refusing redirect from https to {next}"
                        )));
                    }
                    if uri_origin(&next) != origin {
                        auth_header = None;
                    }
                    uri = next;
                }
            }
        }
        Err(HttpError::fatal(format!(
            "more than {MAX_REDIRECTS} redirects"
        )))
    }

    #[allow(clippy::too_many_lines)] // one request: connect, send, judge the head, stream the body
    async fn get_once(
        &self,
        uri: &Uri,
        cond: &Conditional,
        max_bytes: u64,
        sink: &mut dyn BodySink,
        auth_header: Option<&HeaderValue>,
    ) -> Result<Step, HttpError> {
        let https = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            other => {
                return Err(HttpError::fatal(format!(
                    "unsupported scheme {}",
                    other.unwrap_or("(none)")
                )));
            }
        };
        let host = uri
            .host()
            .ok_or_else(|| HttpError::fatal("URL has no host"))?;
        refuse_user_info(uri)?;
        let bare_host = host.trim_start_matches('[').trim_end_matches(']');
        let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
        let tcp = self.connect(bare_host, port).await?;

        let path = uri.path_and_query().map_or("/", |p| p.as_str());
        let mut req = Request::get(path)
            .header(HOST, host_header(uri, host))
            .header(USER_AGENT, &self.user_agent)
            // Lists are text; asking for identity keeps the size cap meaningful.
            .header(ACCEPT_ENCODING, "identity");
        if let Some(auth) = auth_header {
            req = req.header(AUTHORIZATION, auth);
        }
        let (req, range) = conditional_headers(req, cond);
        let req = req
            .body(Empty::<Bytes>::new())
            .map_err(|e| HttpError::fatal(format!("bad request: {e}")))?;

        let resp = if https {
            let name = self.tls_name(bare_host)?;
            let tls = self
                .tls
                .connect(name, tcp)
                .await
                .map_err(|e| HttpError::retry(format!("TLS with {bare_host}: {e}")))?;
            send(TokioIo::new(tls), req).await?
        } else {
            send(TokioIo::new(tcp), req).await?
        };

        let status = resp.status();
        let header = |name| {
            resp.headers()
                .get(name)
                .and_then(|v: &http::HeaderValue| v.to_str().ok())
                .map(str::to_owned)
        };
        if status == StatusCode::NOT_MODIFIED {
            return Ok(Step::Done(Streamed::NotModified));
        }
        if status.is_redirection() {
            return header(LOCATION)
                .map(Step::Redirect)
                .ok_or_else(|| HttpError::fatal(format!("{status} without a Location header")));
        }
        if !status.is_success() {
            let msg = format!("HTTP {status}");
            let retryable = status.is_server_error()
                || status == StatusCode::TOO_MANY_REQUESTS
                || status == StatusCode::REQUEST_TIMEOUT;
            return Err(HttpError {
                message: msg,
                retryable,
            });
        }
        refuse_compressed(header(http::header::CONTENT_ENCODING))?;
        let (etag, last_modified) = (header(ETAG), header(LAST_MODIFIED));
        let announced = resp
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        let (start, whole) = resume_point(
            status,
            range,
            header(http::header::CONTENT_RANGE).as_deref(),
            announced,
        )?;
        sink.begin(&BodyInfo {
            total: whole,
            start,
            etag: etag.clone(),
            last_modified: last_modified.clone(),
        })
        .map_err(HttpError::fatal)?;
        if let Some(len) = announced
            && start.saturating_add(len) > max_bytes
        {
            return Err(HttpError::fatal(too_big(max_bytes, whole.or(Some(len)))));
        }
        let mut body = resp.into_body();
        if start == 0 {
            sink.reset().map_err(HttpError::fatal)?;
        }
        let mut total = start;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| HttpError::retry(format!("reading body: {e}")))?;
            if let Some(chunk) = frame.data_ref() {
                total += chunk.len() as u64;
                if total > max_bytes {
                    return Err(HttpError::fatal(too_big(max_bytes, announced)));
                }
                sink.chunk(chunk).map_err(HttpError::fatal)?;
            }
        }
        if start > 0 {
            return Ok(Step::Done(Streamed::Partial {
                etag,
                last_modified,
                start,
                total: whole,
            }));
        }
        Ok(Step::Done(Streamed::Body {
            etag,
            last_modified,
        }))
    }

    /// Sends one request as is (no redirects followed: OAuth endpoints must not redirect)
    /// and returns the whole response, failing past `max_bytes`. Used by OIDC sign-in
    /// (API-004) for discovery, keys, and the token exchange. The caller applies a timeout.
    pub async fn request(
        &self,
        req: http::Request<Vec<u8>>,
        max_bytes: u64,
    ) -> Result<http::Response<Vec<u8>>, HttpError> {
        let (parts, mut body) = self.request_stream(req).await?;
        let mut data = Vec::new();
        while let Some(chunk) = body.next_chunk().await {
            let chunk = chunk?;
            if data.len() as u64 + chunk.len() as u64 > max_bytes {
                return Err(HttpError::fatal(format!(
                    "response larger than {max_bytes} bytes"
                )));
            }
            data.extend_from_slice(&chunk);
        }
        Ok(http::Response::from_parts(parts, data))
    }

    /// REQ: FLT-017 — sends one request as [`Client::request`] does and returns the response
    /// head and its body to read as it arrives (a Kubernetes watch). The caller bounds each
    /// read with a timeout.
    pub async fn request_stream(
        &self,
        req: http::Request<Vec<u8>>,
    ) -> Result<(http::response::Parts, BodyStream), HttpError> {
        let (parts, body) = req.into_parts();
        let uri = parts.uri.clone();
        let https = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            other => {
                return Err(HttpError::fatal(format!(
                    "unsupported scheme {}",
                    other.unwrap_or("(none)")
                )));
            }
        };
        let host = uri
            .host()
            .ok_or_else(|| HttpError::fatal("URL has no host"))?;
        let bare_host = host.trim_start_matches('[').trim_end_matches(']');
        let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
        let tcp = self.connect(bare_host, port).await?;
        let path = uri.path_and_query().map_or("/", |p| p.as_str());
        let authority = uri.authority().map_or(host, |a| a.as_str()).to_owned();
        let mut out = Request::builder().method(parts.method).uri(path);
        for (k, v) in &parts.headers {
            out = out.header(k, v);
        }
        let req = out
            .header(HOST, authority)
            .header(USER_AGENT, &self.user_agent)
            .body(http_body_util::Full::new(Bytes::from(body)))
            .map_err(|e| HttpError::fatal(format!("bad request: {e}")))?;
        let resp = if https {
            let name = self.tls_name(bare_host)?;
            let tls = self
                .tls
                .connect(name, tcp)
                .await
                .map_err(|e| HttpError::retry(format!("TLS with {bare_host}: {e}")))?;
            send(TokioIo::new(tls), req).await?
        } else {
            send(TokioIo::new(tcp), req).await?
        };
        let (parts, body) = resp.into_parts();
        Ok((parts, BodyStream(body)))
    }

    /// REQ: OBS-006 (T41.2) - sends one request over HTTP/2 (TLS with ALPN `h2` for https, prior
    /// knowledge for http) and returns the response head, its body (at most `max_bytes`) and its
    /// trailers: what a gRPC unary call needs. No redirects. The caller applies a timeout.
    pub async fn request_h2(
        &self,
        req: http::Request<Vec<u8>>,
        max_bytes: u64,
    ) -> Result<(http::response::Parts, Vec<u8>, Option<http::HeaderMap>), HttpError> {
        let (parts, body) = req.into_parts();
        let uri = parts.uri.clone();
        let https = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            other => {
                return Err(HttpError::fatal(format!(
                    "unsupported scheme {}",
                    other.unwrap_or("(none)")
                )));
            }
        };
        let host = uri
            .host()
            .ok_or_else(|| HttpError::fatal("URL has no host"))?;
        let bare_host = host.trim_start_matches('[').trim_end_matches(']');
        let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
        let tcp = self.connect(bare_host, port).await?;
        let mut out = Request::builder().method(parts.method).uri(uri.clone());
        for (k, v) in &parts.headers {
            out = out.header(k, v);
        }
        let req = out
            .header(USER_AGENT, &self.user_agent)
            .body(http_body_util::Full::new(Bytes::from(body)))
            .map_err(|e| HttpError::fatal(format!("bad request: {e}")))?;
        let resp = if https {
            let name = self.tls_name(bare_host)?;
            let tls = self
                .tls_h2
                .connect(name, tcp)
                .await
                .map_err(|e| HttpError::retry(format!("TLS with {bare_host}: {e}")))?;
            send_h2(TokioIo::new(tls), req).await?
        } else {
            send_h2(TokioIo::new(tcp), req).await?
        };
        let (parts, mut body) = resp.into_parts();
        let mut data = Vec::new();
        let mut trailers = None;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| HttpError::retry(format!("reading body: {e}")))?;
            match frame.into_data() {
                Ok(chunk) => {
                    if data.len() as u64 + chunk.len() as u64 > max_bytes {
                        return Err(HttpError::fatal(format!(
                            "response larger than {max_bytes} bytes"
                        )));
                    }
                    data.extend_from_slice(&chunk);
                }
                Err(frame) => {
                    if let Ok(t) = frame.into_trailers() {
                        trailers = Some(t);
                    }
                }
            }
        }
        Ok((parts, data, trailers))
    }

    async fn connect(&self, host: &str, port: u16) -> Result<TcpStream, HttpError> {
        let mut ips = match host.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => self
                .resolver
                .resolve(host)
                .await
                .map_err(HttpError::retry)?,
        };
        if ips.is_empty() {
            return Err(HttpError::retry(format!("{host} has no addresses")));
        }
        // REQ: API-002, AGT-009 (review 06 q5) — checked on the resolved address, at every
        // redirect hop, so neither a name nor a redirect gets around it.
        if !self.link_local {
            ips.retain(|ip| !link_local(*ip));
            if ips.is_empty() {
                return Err(HttpError::fatal(format!(
                    "{host} is a link-local or cloud-metadata address: refused (set [filter] allow_link_local_urls = true for a list hosted there)"
                )));
            }
        }
        let mut last = String::new();
        for ip in ips {
            let addr = SocketAddr::new(ip, port);
            match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
                Ok(Ok(s)) => return Ok(s),
                Ok(Err(e)) => last = format!("connect {addr}: {e}"),
                Err(_) => last = format!("connect {addr}: timed out"),
            }
        }
        Err(HttpError::retry(last))
    }
}

/// REQ: OBS-902 (T26.9) - the request's conditional headers: a resumed download is `Range` with
/// `If-Range` (and returns the offset asked for); a range with no validator is not sent (the file
/// could have changed under it); otherwise the usual `If-None-Match` and `If-Modified-Since`.
fn conditional_headers(
    mut req: http::request::Builder,
    cond: &Conditional,
) -> (http::request::Builder, Option<u64>) {
    let validator = cond.etag.as_ref().or(cond.last_modified.as_ref());
    let range = cond.range_from.filter(|&n| n > 0).zip(validator);
    if let Some((n, v)) = range {
        req = req.header(RANGE, format!("bytes={n}-")).header(IF_RANGE, v);
    } else {
        if let Some(etag) = &cond.etag {
            req = req.header(IF_NONE_MATCH, etag);
        }
        if let Some(lm) = &cond.last_modified {
            req = req.header(IF_MODIFIED_SINCE, lm);
        }
    }
    (req, range.map(|(n, _)| n))
}

/// REQ: OBS-902 (T26.9) - where a success body starts and how long the whole file is: a 206 is
/// accepted only for the range that was asked, and says the whole length in `Content-Range`; a 200
/// starts at 0.
fn resume_point(
    status: StatusCode,
    asked: Option<u64>,
    content_range: Option<&str>,
    announced: Option<u64>,
) -> Result<(u64, Option<u64>), HttpError> {
    if status != StatusCode::PARTIAL_CONTENT {
        return Ok((0, announced));
    }
    match (asked, content_range.and_then(parse_content_range)) {
        (Some(n), Some((s, total))) if s == n => Ok((n, total)),
        _ => Err(HttpError::fatal("unexpected partial response")),
    }
}

/// `bytes S-E/T` as `(S, Some(T))`; `T` may be `*`.
fn parse_content_range(v: &str) -> Option<(u64, Option<u64>)> {
    let rest = v.trim().strip_prefix("bytes ")?;
    let (range, total) = rest.split_once('/')?;
    let (s, _e) = range.split_once('-')?;
    Some((s.trim().parse().ok()?, total.trim().parse().ok()))
}

enum Step {
    Done(Streamed),
    Redirect(String),
}

/// A response body read as it arrives ([`Client::request_stream`]).
#[derive(Debug)]
pub struct BodyStream(hyper::body::Incoming);

impl BodyStream {
    /// The next piece of the body; `None` at its end.
    pub async fn next_chunk(&mut self) -> Option<Result<Bytes, HttpError>> {
        loop {
            match self.0.frame().await? {
                Ok(f) => {
                    if let Ok(d) = f.into_data() {
                        return Some(Ok(d));
                    }
                }
                Err(e) => return Some(Err(HttpError::retry(format!("reading body: {e}")))),
            }
        }
    }
}

async fn send<I, B>(
    io: I,
    req: Request<B>,
) -> Result<http::Response<hyper::body::Incoming>, HttpError>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| HttpError::retry(format!("HTTP handshake: {e}")))?;
    // The connection task ends when the response body is consumed or dropped.
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
        .send_request(req)
        .await
        .map_err(|e| HttpError::retry(format!("request: {e}")))
}

async fn send_h2<I>(
    io: I,
    req: Request<http_body_util::Full<Bytes>>,
) -> Result<http::Response<hyper::body::Incoming>, HttpError>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(hyper_util::rt::TokioExecutor::new(), io)
            .await
            .map_err(|e| HttpError::retry(format!("HTTP/2 handshake: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
        .send_request(req)
        .await
        .map_err(|e| HttpError::retry(format!("request: {e}")))
}

/// REQ: FLT-004 — a server that ignores `Accept-Encoding: identity` and compresses anyway
/// would hand the parser a binary blob (and make the size cap meaningless): refused, so the
/// last good copy stays.
fn refuse_compressed(encoding: Option<String>) -> Result<(), HttpError> {
    match encoding {
        Some(enc) if !enc.trim().eq_ignore_ascii_case("identity") => Err(HttpError::fatal(
            format!("compressed response (Content-Encoding: {enc}); lists must be sent as is"),
        )),
        _ => Ok(()),
    }
}

/// REQ: T24.27 — the Lists page reads `larger than the N-byte limit` and, when the server
/// announced it, `the server says it is M bytes`, to offer a raised limit for the list.
fn too_big(max: u64, announced: Option<u64>) -> String {
    match announced {
        Some(len) => format!(
            "larger than the {max}-byte limit (the server says it is {len} bytes; raise max_bytes for this list)"
        ),
        None => format!("larger than the {max}-byte limit (raise max_bytes for this list)"),
    }
}

/// Absolute or relative `Location` against the current URI.
fn resolve_location(base: &Uri, location: &str) -> Result<Uri, HttpError> {
    let bad =
        |e: &dyn std::fmt::Display| HttpError::fatal(format!("bad redirect `{location}`: {e}"));
    if location.contains("://") {
        return location.parse().map_err(|e| bad(&e));
    }
    let scheme = base.scheme_str().unwrap_or("https");
    let authority = base.authority().map_or("", |a| a.as_str());
    let path = if location.starts_with("//") {
        return format!("{scheme}:{location}").parse().map_err(|e| bad(&e));
    } else if location.starts_with('/') {
        location.to_owned()
    } else {
        let dir = base.path().rsplit_once('/').map_or("", |(d, _)| d);
        format!("{dir}/{location}")
    };
    format!("{scheme}://{authority}{path}")
        .parse()
        .map_err(|e| bad(&e))
}

/// REQ: FLT-004, API-014 — user information is never sent: no Basic auth is built, and a URL that
/// has some is refused. The URL is not quoted, so its password can't reach a log or an error.
fn refuse_user_info(uri: &Uri) -> Result<(), HttpError> {
    if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
        return Err(HttpError::fatal(
            "the list URL has user information, which is not sent: remove it from the URL",
        ));
    }
    Ok(())
}

/// REQ: FLT-004 — the `Host` header: the host, and the port when the URL names one.
fn host_header(uri: &Uri, host: &str) -> String {
    match uri.port_u16() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    }
}

/// Normalized `(scheme, lowercased_host, effective_port)` for same-origin checks on redirects.
fn uri_origin(uri: &Uri) -> (String, String, u16) {
    let scheme = uri.scheme_str().unwrap_or("").to_ascii_lowercase();
    let host = uri.host().unwrap_or("").to_ascii_lowercase();
    let port = uri
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    (scheme, host, port)
}

/// Builds `Authorization: Basic <base64(user:pass)>`, marking it sensitive so hyper/tracing redact it.
fn basic_auth_header(auth: BasicAuth<'_>) -> Result<HeaderValue, HttpError> {
    let mut raw = Vec::with_capacity(auth.user.len() + 1 + auth.pass.len());
    raw.extend_from_slice(auth.user.as_bytes());
    raw.push(b':');
    raw.extend_from_slice(auth.pass.as_bytes());
    let encoded = base64_encode(&raw);
    raw.fill(0);
    let mut val = HeaderValue::from_str(&format!("Basic {encoded}"))
        .map_err(|_| HttpError::fatal("invalid credential header"))?;
    val.set_sensitive(true);
    Ok(val)
}

/// Minimal RFC 4648 standard Base64 encoder (with `=` padding) — avoids adding a crate.
fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((n >> 6) & 0x3f) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(n & 0x3f) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A resolver that sends every name to the cloud metadata address.
    struct Metadata;

    impl Resolve for Metadata {
        fn resolve<'a>(
            &'a self,
            _host: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>,
        > {
            Box::pin(async { Ok(vec![IpAddr::from([169, 254, 169, 254])]) })
        }
    }

    // REQ: API-002, AGT-009 (review 06 q5) — link-local and metadata addresses are refused by
    // address, whatever name leads there, unless allowed.
    #[tokio::test]
    async fn api_002_link_local_addresses_are_refused() {
        assert!(link_local(IpAddr::from([169, 254, 169, 254])));
        assert!(link_local("fe80::1".parse().unwrap()));
        assert!(link_local("fd00:ec2::254".parse().unwrap()));
        assert!(link_local("::ffff:169.254.1.1".parse().unwrap()));
        assert!(
            !link_local(IpAddr::from([192, 168, 1, 5])),
            "a LAN list is fine"
        );
        assert!(!link_local("fd00::5".parse().unwrap()));
        // The public name of the same test (a mail client uses it): the same class, no wider.
        assert!(is_link_local_or_metadata(
            "169.254.169.254".parse().unwrap()
        ));
        assert!(is_link_local_or_metadata(
            "::ffff:169.254.169.254".parse().unwrap()
        ));
        assert!(!is_link_local_or_metadata("127.0.0.1".parse().unwrap()));
        assert!(!is_link_local_or_metadata("10.0.0.5".parse().unwrap()));
        assert!(!is_link_local_or_metadata("::1".parse().unwrap()));
        let client = Client::new(Arc::new(Metadata), &[]).unwrap();
        let e = client
            .get(
                "http://metadata.example/latest",
                &Conditional::default(),
                1024,
            )
            .await
            .unwrap_err();
        assert!(format!("{e:?}").contains("link-local"), "{e:?}");
    }

    // REQ: OBS-902 (T26.9) - a resumed request is `Range` with the validator as `If-Range`, and with no
    // validator no range is sent; a 206 is taken only for the range that was asked.
    #[test]
    fn obs_902_range_request_and_partial_response() {
        let head = |cond: &Conditional| {
            let (b, asked) = conditional_headers(Request::get("/x"), cond);
            (b.body(()).unwrap().headers().clone(), asked)
        };
        let (h, asked) = head(&Conditional {
            etag: Some("\"v1\"".to_owned()),
            range_from: Some(100),
            ..Conditional::default()
        });
        assert_eq!(asked, Some(100));
        assert_eq!(h[RANGE], "bytes=100-");
        assert_eq!(h[IF_RANGE], "\"v1\"");
        assert!(
            h.get(IF_NONE_MATCH).is_none(),
            "a range replaces the conditional"
        );
        let (h, asked) = head(&Conditional {
            range_from: Some(100),
            ..Conditional::default()
        });
        assert_eq!(asked, None);
        assert!(h.get(RANGE).is_none(), "no validator, no range");
        let (h, _) = head(&Conditional {
            etag: Some("\"v1\"".to_owned()),
            ..Conditional::default()
        });
        assert_eq!(h[IF_NONE_MATCH], "\"v1\"");

        assert_eq!(
            parse_content_range("bytes 100-199/200"),
            Some((100, Some(200)))
        );
        assert_eq!(parse_content_range("bytes 100-199/*"), Some((100, None)));
        assert_eq!(parse_content_range("items 1-2/3"), None);
        let ok = StatusCode::OK;
        let partial = StatusCode::PARTIAL_CONTENT;
        assert_eq!(
            resume_point(ok, Some(100), None, Some(50)).unwrap(),
            (0, Some(50))
        );
        assert_eq!(
            resume_point(partial, Some(100), Some("bytes 100-199/200"), Some(100)).unwrap(),
            (100, Some(200))
        );
        // Another range than the one asked, none asked, or no Content-Range: refused.
        assert!(resume_point(partial, Some(100), Some("bytes 0-199/200"), None).is_err());
        assert!(resume_point(partial, None, Some("bytes 100-199/200"), None).is_err());
        assert!(resume_point(partial, Some(100), None, None).is_err());
    }

    #[test]
    fn redirect_locations() {
        let base: Uri = "https://lists.example.com/a/b/list.txt?x=1"
            .parse()
            .unwrap();
        let r = |l| resolve_location(&base, l).unwrap().to_string();
        assert_eq!(
            r("https://cdn.example.net/l.txt"),
            "https://cdn.example.net/l.txt"
        );
        assert_eq!(r("/other.txt"), "https://lists.example.com/other.txt");
        assert_eq!(r("next.txt"), "https://lists.example.com/a/b/next.txt");
        assert_eq!(r("//mirror.example.org/l"), "https://mirror.example.org/l");
    }

    // REQ: OBS-902, OPS-014 (T26.11) - Basic Auth goes to the initial origin and same-origin
    // redirects, is permanently stripped on a cross-origin redirect (even if redirected back), and
    // is never printed by Debug or errors.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn obs_902_basic_auth_strips_on_cross_origin_redirect() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let auth = BasicAuth {
            user: "12345",
            pass: "SUPER-SECRET-PW",
        };
        assert!(!format!("{auth:?}").contains("SUPER-SECRET-PW"));
        assert_eq!(
            base64_encode(b"12345:SUPER-SECRET-PW"),
            "MTIzNDU6U1VQRVItU0VDUkVULVBX"
        );
        assert_eq!(base64_encode(b"a"), "YQ==");
        assert_eq!(base64_encode(b"ab"), "YWI=");
        assert_eq!(base64_encode(b"abc"), "YWJj");

        let la = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lb = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pa = la.local_addr().unwrap().port();
        let pb = lb.local_addr().unwrap().port();
        let seen = Arc::new(std::sync::Mutex::new(Vec::<(String, Option<String>)>::new()));

        let sa = Arc::clone(&seen);
        let ta = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut sock, _) = la.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = text
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("")
                    .to_owned();
                let hdr = text
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                    .map(|l| l.split_once(':').unwrap().1.trim().to_owned());
                sa.lock().unwrap().push((path.clone(), hdr));
                let resp = match path.as_str() {
                    "/step1" => {
                        "HTTP/1.1 302 Found\r\nLocation: /step2\r\nContent-Length: 0\r\n\r\n"
                            .to_owned()
                    }
                    "/step2" => format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{pb}/step3\r\nContent-Length: 0\r\n\r\n"
                    ),
                    _ => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_owned(),
                };
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        let sb = Arc::clone(&seen);
        let tb = tokio::spawn(async move {
            let (mut sock, _) = lb.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let text = String::from_utf8_lossy(&buf[..n]).to_string();
            let hdr = text
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                .map(|l| l.split_once(':').unwrap().1.trim().to_owned());
            sb.lock().unwrap().push(("/step3".to_owned(), hdr));
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{pa}/final\r\nContent-Length: 0\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let client = Client::new(Arc::new(SystemResolver), &[]).unwrap();
        let res = client
            .get_auth(
                &format!("http://127.0.0.1:{pa}/step1"),
                &Conditional::default(),
                1024,
                Some(auth),
            )
            .await
            .unwrap();
        ta.await.unwrap();
        tb.await.unwrap();
        match res {
            Response::Body { data, .. } => assert_eq!(data, b"ok"),
            other @ Response::NotModified => panic!("unexpected {other:?}"),
        }
        let log = seen.lock().unwrap().clone();
        let want = Some(format!("Basic {}", base64_encode(b"12345:SUPER-SECRET-PW")));
        assert_eq!(
            log,
            vec![
                ("/step1".to_owned(), want.clone()),
                ("/step2".to_owned(), want),
                ("/step3".to_owned(), None),
                ("/final".to_owned(), None),
            ]
        );
        // A failed request carrying Basic Auth never echoes the password.
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let err = client
            .get_auth(
                &format!("http://127.0.0.1:{closed_port}/step1"),
                &Conditional::default(),
                1024,
                Some(BasicAuth {
                    user: "12345",
                    pass: "SUPER-SECRET-PW\r\n",
                }),
            )
            .await
            .unwrap_err();
        assert!(
            !err.message.contains("SUPER-SECRET-PW"),
            "password leaked in error: {}",
            err.message
        );
    }
}

/// Accepts any server certificate (see [`Client::insecure`]).
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
