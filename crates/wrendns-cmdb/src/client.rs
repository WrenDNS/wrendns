// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.11a) - the pull loop's HTTP client: HTTP/1.1, one connection per request,
//! `http://` or `https://` (rustls, the Mozilla roots and an optional CA file for a node with its
//! own certificate), a bearer token, bounded bodies and timeouts. It only issues GETs.
//!
//! REQ: DSC-920 (fix/cmdb-pull-with-paired-token) - the credential: a paired companion uses its
//! own paired token (read at each call, rotation pulled once in all) and talks only to the paired
//! node's addresses ([`crate::signin::Signin::node_get`]); the token file or
//! `WRENDNS_CMDB_NODE_TOKEN` is for an unpaired companion.

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Empty, Limited};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::pull::{Feed, FeedError, Page, SnapPage};

const TIMEOUT: Duration = Duration::from_secs(30);
/// A page is at most 1 MiB of items (design section 3.3); the answer is bounded a little above.
const MAX_BODY: usize = 4 << 20;

/// The node's feed over HTTP.
#[derive(Clone)]
pub struct HttpFeed {
    scheme_tls: bool,
    host: String,
    port: u16,
    base_path: String,
    auth: Auth,
    tls: Arc<ClientConfig>,
}

/// How the pull authenticates (never printed).
#[derive(Clone)]
enum Auth {
    /// A token from the file or the environment (an unpaired companion).
    Token(Arc<zeroize::Zeroizing<String>>),
    /// The companion's own paired token, through the sign-in; `only`: the node address the
    /// operator named (one of the pairing's), else any of the pairing's addresses.
    Paired {
        signin: Arc<crate::signin::Signin>,
        only: Option<String>,
    },
}

/// Which credential the pull uses, as the status shows it (never the value).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PullCredential {
    /// The companion's own paired token.
    Paired,
    /// The token file or `WRENDNS_CMDB_NODE_TOKEN` (an unpaired companion).
    TokenFile,
    /// No credential: the pull is off.
    #[default]
    None,
}

impl std::fmt::Debug for HttpFeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The token is a secret: never printed.
        f.debug_struct("HttpFeed")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls", &self.scheme_tls)
            .field("credential", &self.credential())
            .finish_non_exhaustive()
    }
}

/// Why a node address or CA file was refused.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ConfigError(pub String);

impl HttpFeed {
    /// A client for the node at `url` (`https://node-a.example.test:8443`), reading with `token`.
    /// `ca_pem` is an extra CA certificate (PEM) the node's certificate may chain to.
    pub fn new(url: &str, token: &str, ca_pem: Option<&str>) -> Result<Self, ConfigError> {
        let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(ConfigError(
                "the node address starts with http:// or https://".into(),
            ));
        };
        let (authority, path) = rest.split_once('/').map_or((rest, ""), |(a, p)| (a, p));
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => (
                h,
                p.parse::<u16>()
                    .map_err(|_| ConfigError("a bad port".into()))?,
            ),
            _ => (authority, if tls { 443 } else { 80 }),
        };
        let host = host.trim_matches(['[', ']']);
        if host.is_empty() {
            return Err(ConfigError("the node address has no host".into()));
        }
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(pem) = ca_pem {
            for der in pem_certs(pem)? {
                roots
                    .add(der)
                    .map_err(|e| ConfigError(format!("the CA certificate: {e}")))?;
            }
        }
        let provider = crate::tls::provider();
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ConfigError(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            scheme_tls: tls,
            host: host.to_owned(),
            port,
            base_path: format!("/{}", path.trim_matches('/'))
                .trim_end_matches('/')
                .to_owned(),
            auth: Auth::Token(Arc::new(zeroize::Zeroizing::new(token.to_owned()))),
            tls: Arc::new(cfg),
        })
    }

    /// A feed for a paired companion: its own paired token, to the paired node only. `url` (the
    /// operator's node address) must be one of the pairing's addresses; `None` uses them all.
    pub fn paired(
        signin: Arc<crate::signin::Signin>,
        url: Option<&str>,
    ) -> Result<Self, ConfigError> {
        let mut feed = match url {
            Some(u) => {
                if !signin.is_node_address(u) {
                    return Err(ConfigError(
                        "the node address is not one of the paired node's addresses: the companion's paired token is only sent to the paired node".into(),
                    ));
                }
                Self::new(u, "", None)?
            }
            None => Self::new("https://paired.invalid", "", None)?,
        };
        feed.auth = Auth::Paired {
            signin,
            only: url.map(str::to_owned),
        };
        Ok(feed)
    }

    /// REQ: DSC-920 (fix/cmdb-pull-with-paired-token) - the pull's feed, by precedence: a paired
    /// companion's own paired token (to `url` when it is one of the pairing's addresses, else to
    /// the pairing's addresses when `url` is unset); else the token from the file or
    /// `WRENDNS_CMDB_NODE_TOKEN` with `url`. `Ok((None, why))`: no pull, and why when paired.
    pub fn choose(
        signin: Option<&Arc<crate::signin::Signin>>,
        url: Option<&str>,
        token: Option<&str>,
        ca_pem: Option<&str>,
    ) -> Result<(Option<Self>, Option<String>), ConfigError> {
        let by_token = || match (url, token) {
            (Some(u), Some(t)) => Self::new(u, t, ca_pem).map(Some),
            _ => Ok(None),
        };
        let Some(s) = signin else {
            return Ok((by_token()?, None));
        };
        match Self::paired(s.clone(), url) {
            Ok(f) => Ok((Some(f), None)),
            Err(e) => Ok(match by_token()? {
                Some(f) => (Some(f), None),
                None => (None, Some(e.0)),
            }),
        }
    }

    /// Which credential this feed presents.
    pub const fn credential(&self) -> PullCredential {
        match self.auth {
            Auth::Token(_) => PullCredential::TokenFile,
            Auth::Paired { .. } => PullCredential::Paired,
        }
    }

    /// A GET of `path_and_query` under the node's address: the status and the body (at most
    /// 4 MiB), whatever the status.
    pub async fn get_raw(
        &self,
        path_and_query: &str,
    ) -> Result<(StatusCode, bytes::Bytes), FeedError> {
        self.get(path_and_query).await
    }

    /// REQ: DSC-919 (T31.12) - sends a JSON PUT to the node (`PUT /api/v1/clients/{id}/cmdb-hint`)
    /// using the companion's configured credential (paired token or token file).
    pub async fn put_json(
        &self,
        path_and_query: &str,
        body: &[u8],
    ) -> Result<(StatusCode, bytes::Bytes), FeedError> {
        let token = match &self.auth {
            Auth::Token(t) => t.clone(),
            Auth::Paired { signin, only } => {
                return signin
                    .node_put(
                        only.as_deref(),
                        &format!("{}{}", self.base_path, path_and_query),
                        body.to_vec(),
                    )
                    .await
                    .map_err(|e| FeedError::Transport(e.to_string()));
            }
        };
        let t = |e: &dyn std::fmt::Display| FeedError::Transport(e.to_string());
        let body_bytes = bytes::Bytes::copy_from_slice(body);
        let work = async {
            let tcp = TcpStream::connect((self.host.as_str(), self.port))
                .await
                .map_err(|e| t(&e))?;
            let req = Request::builder()
                .method("PUT")
                .uri(format!("{}{}", self.base_path, path_and_query))
                .header(http::header::HOST, &self.host)
                .header(
                    http::header::AUTHORIZATION,
                    format!("Bearer {}", token.as_str()),
                )
                .header(http::header::CONTENT_TYPE, "application/json")
                .header(http::header::ACCEPT, "application/json")
                .header(
                    http::header::USER_AGENT,
                    concat!("wrendns-cmdb/", env!("CARGO_PKG_VERSION")),
                )
                .body(http_body_util::Full::new(body_bytes))
                .map_err(|e| t(&e))?;
            if self.scheme_tls {
                let name = ServerName::try_from(self.host.clone()).map_err(|e| t(&e))?;
                let s = TlsConnector::from(self.tls.clone())
                    .connect(name, tcp)
                    .await
                    .map_err(|e| t(&e))?;
                send_full(TokioIo::new(s), req).await
            } else {
                send_full(TokioIo::new(tcp), req).await
            }
        };
        tokio::time::timeout(TIMEOUT, work)
            .await
            .map_err(|_| FeedError::Transport("the node did not answer in time".into()))?
    }

    /// REQ: DSC-926 (T31.15) - sends a JSON POST to the primary node
    /// (`POST /api/v1/alerts/companion`), returning `(status, body, retry_after_secs, node_name)`.
    pub async fn post_json(
        &self,
        path_and_query: &str,
        body: &[u8],
    ) -> Result<(StatusCode, bytes::Bytes, Option<u64>, String), FeedError> {
        let token = match &self.auth {
            Auth::Token(t) => t.clone(),
            Auth::Paired { signin, only } => {
                return signin
                    .node_post_primary(
                        only.as_deref(),
                        &format!("{}{}", self.base_path, path_and_query),
                        body.to_vec(),
                    )
                    .await
                    .map_err(|e| FeedError::Transport(e.to_string()));
            }
        };
        let t = |e: &dyn std::fmt::Display| FeedError::Transport(e.to_string());
        let body_bytes = bytes::Bytes::copy_from_slice(body);
        let target = format!("{}:{}", self.host, self.port);
        let work = async {
            let tcp = TcpStream::connect((self.host.as_str(), self.port))
                .await
                .map_err(|e| t(&e))?;
            let req = Request::builder()
                .method("POST")
                .uri(format!("{}{}", self.base_path, path_and_query))
                .header(http::header::HOST, &self.host)
                .header(
                    http::header::AUTHORIZATION,
                    format!("Bearer {}", token.as_str()),
                )
                .header(http::header::CONTENT_TYPE, "application/json")
                .header(http::header::ACCEPT, "application/json")
                .header(
                    http::header::USER_AGENT,
                    concat!("wrendns-cmdb/", env!("CARGO_PKG_VERSION")),
                )
                .body(http_body_util::Full::new(body_bytes))
                .map_err(|e| t(&e))?;
            if self.scheme_tls {
                let name = ServerName::try_from(self.host.clone()).map_err(|e| t(&e))?;
                let s = TlsConnector::from(self.tls.clone())
                    .connect(name, tcp)
                    .await
                    .map_err(|e| t(&e))?;
                send_full_with_retry(TokioIo::new(s), req).await
            } else {
                send_full_with_retry(TokioIo::new(tcp), req).await
            }
        };
        let (status, bytes, retry_after) = tokio::time::timeout(TIMEOUT, work)
            .await
            .map_err(|_| FeedError::Transport("the node did not answer in time".into()))??;
        Ok((status, bytes, retry_after, target))
    }

    async fn get(&self, path_and_query: &str) -> Result<(StatusCode, bytes::Bytes), FeedError> {
        let token = match &self.auth {
            Auth::Token(t) => t.clone(),
            Auth::Paired { signin, only } => {
                return signin
                    .node_get(
                        only.as_deref(),
                        &format!("{}{}", self.base_path, path_and_query),
                    )
                    .await
                    .map_err(|e| FeedError::Transport(e.to_string()));
            }
        };
        let t = |e: &dyn std::fmt::Display| FeedError::Transport(e.to_string());
        let work = async {
            let tcp = TcpStream::connect((self.host.as_str(), self.port))
                .await
                .map_err(|e| t(&e))?;
            let req = Request::builder()
                .method("GET")
                .uri(format!("{}{}", self.base_path, path_and_query))
                .header(http::header::HOST, &self.host)
                .header(
                    http::header::AUTHORIZATION,
                    format!("Bearer {}", token.as_str()),
                )
                .header(http::header::ACCEPT, "application/json")
                .header(
                    http::header::USER_AGENT,
                    concat!("wrendns-cmdb/", env!("CARGO_PKG_VERSION")),
                )
                .body(Empty::<bytes::Bytes>::new())
                .map_err(|e| t(&e))?;
            if self.scheme_tls {
                let name = ServerName::try_from(self.host.clone()).map_err(|e| t(&e))?;
                let s = TlsConnector::from(self.tls.clone())
                    .connect(name, tcp)
                    .await
                    .map_err(|e| t(&e))?;
                send(TokioIo::new(s), req).await
            } else {
                send(TokioIo::new(tcp), req).await
            }
        };
        tokio::time::timeout(TIMEOUT, work)
            .await
            .map_err(|_| FeedError::Transport("the node did not answer in time".into()))?
    }

    async fn json<T: serde::de::DeserializeOwned>(&self, path: String) -> Result<T, FeedError> {
        let (status, body) = self.get(&path).await?;
        if status == StatusCode::OK {
            return serde_json::from_slice(&body).map_err(|e| {
                FeedError::Transport(format!("the answer is not what was expected: {e}"))
            });
        }
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        if status == StatusCode::GONE
            && v.get("code").and_then(|c| c.as_str()) == Some("snapshot_required")
        {
            return Err(FeedError::SnapshotRequired);
        }
        let detail = v
            .get("detail")
            .and_then(|d| d.as_str())
            .unwrap_or("no detail")
            .chars()
            .take(200)
            .collect::<String>();
        Err(FeedError::Status(status.as_u16(), detail))
    }
}

async fn send_full<I>(
    io: I,
    req: Request<http_body_util::Full<bytes::Bytes>>,
) -> Result<(StatusCode, bytes::Bytes), FeedError>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (s, b, _) = send_full_with_retry(io, req).await?;
    Ok((s, b))
}

async fn send_full_with_retry<I>(
    io: I,
    req: Request<http_body_util::Full<bytes::Bytes>>,
) -> Result<(StatusCode, bytes::Bytes, Option<u64>), FeedError>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let t = |e: &dyn std::fmt::Display| FeedError::Transport(e.to_string());
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| t(&e))?;
    let driver = tokio::spawn(conn);
    let resp = sender.send_request(req).await.map_err(|e| t(&e))?;
    let status = resp.status();
    let retry_after = resp
        .headers()
        .get(http::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    let body = Limited::new(resp.into_body(), MAX_BODY)
        .collect()
        .await
        .map_err(|e| t(&e))?
        .to_bytes();
    driver.abort();
    Ok((status, body, retry_after))
}

async fn send<I>(
    io: I,
    req: Request<Empty<bytes::Bytes>>,
) -> Result<(StatusCode, bytes::Bytes), FeedError>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let t = |e: &dyn std::fmt::Display| FeedError::Transport(e.to_string());
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| t(&e))?;
    let driver = tokio::spawn(conn);
    let resp = sender.send_request(req).await.map_err(|e| t(&e))?;
    let status = resp.status();
    let body = Limited::new(resp.into_body(), MAX_BODY)
        .collect()
        .await
        .map_err(|e| t(&e))?
        .to_bytes();
    driver.abort();
    Ok((status, body))
}

/// Percent-encodes a query value.
pub(crate) fn enc(s: &str) -> String {
    // The cursor and page token are ASCII `[0-9a-f.:_-]`; anything else is percent-encoded.
    s.bytes().fold(String::new(), |mut o, b| {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            o.push(char::from(b));
        } else {
            let _ = write!(o, "%{b:02X}");
        }
        o
    })
}

impl Feed for HttpFeed {
    async fn page(&self, after: Option<&str>) -> Result<Page, FeedError> {
        let q = after.map_or(String::new(), |a| format!("&after={}", enc(a)));
        self.json(format!("/api/v1/observations?limit=500{q}"))
            .await
    }

    async fn snapshot(&self, after: Option<&str>) -> Result<SnapPage, FeedError> {
        let q = after.map_or(String::new(), |a| format!("&after={}", enc(a)));
        self.json(format!("/api/v1/observations/snapshot?limit=500{q}"))
            .await
    }
}

/// The certificates of a PEM file.
pub fn pem_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>, ConfigError> {
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after = &rest[start + 27..];
        let Some(end) = after.find("-----END CERTIFICATE-----") else {
            return Err(ConfigError("a CA certificate has no END line".into()));
        };
        let b64: String = after[..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| ConfigError(format!("a CA certificate is not base64: {e}")))?;
        out.push(CertificateDer::from(der));
        rest = &after[end + 25..];
    }
    if out.is_empty() {
        return Err(ConfigError("the CA file holds no certificate".into()));
    }
    Ok(out)
}
