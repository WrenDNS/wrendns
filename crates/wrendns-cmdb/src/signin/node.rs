// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.11b; contract v1, `docs/design/companion-plugins.md` sections 7.13 and
//! 7.14.5) - the calls the sign-in makes to the cluster's members with the companion token:
//! `GET /api/v1/companions/self/keys`, `GET .../self/ended-sessions`, `POST .../self/introspect`
//! and `POST .../self/token/rotated`. Each call goes to one member, over its pins, trying its
//! `api` addresses in the listed order (the last one that worked first, while it is still
//! listed), with a short timeout and a bounded answer.
//!
//! REQ: API-906 (contract v1 section 6.1, issue 559) - an address can lead to another member than the
//! one that lists it (a name on the cluster's shared address). An answer that names its node is taken
//! only when that is the member called; otherwise the next address is tried. A refusal of the token
//! names nobody, so over an address that several members list it is no member's own.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::keys::Member;

/// The most bytes of an answer.
// REQ: DSC-920 (fix/cmdb-pull-with-paired-token) - the pull's pages come this way when paired,
// so the bound is the pull client's own (4 MiB).
const MAX_ANSWER: usize = 4 << 20;

/// Why a call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// No answer (connection, TLS, timeout).
    Transport(String),
    /// An answer with this status and code.
    Status(u16, String),
    /// The token was refused with this status and code, but only over addresses that other members
    /// list too: it isn't known by which member.
    RefusedBySome(u16, String),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(m) => write!(f, "no answer: {m}"),
            Self::Status(s, c) => write!(f, "answered {s} ({c})"),
            Self::RefusedBySome(s, c) => {
                write!(f, "answered {s} ({c}) at an address that members share")
            }
        }
    }
}

/// The client: TLS configurations per pin set, and the address of each member that worked last.
#[derive(Debug, Default)]
pub struct NodeClient {
    extra_ca: Vec<CertificateDer<'static>>,
    last_ok: Mutex<HashMap<String, String>>,
    /// The addresses that more than one member lists.
    shared: Mutex<HashSet<String>>,
}

/// Whether the answer to a GET of `path` names the member that gave it.
fn names_its_node(path: &str) -> bool {
    matches!(
        path.split('?').next(),
        Some(
            "/api/v1/companions/self"
                | "/api/v1/companions/self/keys"
                | "/api/v1/companions/self/ended-sessions"
        )
    )
}

/// An answer, and whether it is certain that the member called gave it.
#[derive(Debug, Clone)]
pub struct Answer {
    pub status: StatusCode,
    pub body: Bytes,
    pub retry_after: Option<u64>,
    /// It names the member, or it came over an address that no other member lists.
    pub own: bool,
}

/// Whether an answer says that the member doesn't take the token.
pub fn refuses_token(status: u16, code: &str) -> bool {
    status == 401 && matches!(code, "token_invalid" | "companion_removed")
}

struct Target {
    tls: bool,
    host: String,
    port: u16,
}

/// Whether two addresses name the same scheme, host and port (a default port written or not,
/// the host's case ignored).
pub(crate) fn same_origin(a: &str, b: &str) -> bool {
    match (target(a), target(b)) {
        (Some(x), Some(y)) => {
            x.tls == y.tls && x.port == y.port && x.host.eq_ignore_ascii_case(&y.host)
        }
        _ => false,
    }
}

fn target(origin: &str) -> Option<Target> {
    let (tls, rest) = match origin.strip_prefix("https://") {
        Some(r) => (true, r),
        // Only a development build lists an `http://` member (`keys::origin_ok`).
        None => (false, origin.strip_prefix("http://")?),
    };
    let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
        let (h, after) = v6.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => {
                if tls {
                    443
                } else {
                    80
                }
            }
            None => return None,
        };
        (h.to_owned(), port)
    } else {
        match rest.rsplit_once(':') {
            Some((h, p)) => (h.to_owned(), p.parse().ok()?),
            None => (rest.to_owned(), if tls { 443 } else { 80 }),
        }
    };
    (!host.is_empty()).then_some(Target { tls, host, port })
}

impl NodeClient {
    /// A client that also trusts `extra_ca` for members pinned `webpki`.
    pub fn new(extra_ca: Vec<CertificateDer<'static>>) -> Self {
        Self {
            extra_ca,
            last_ok: Mutex::new(HashMap::new()),
            shared: Mutex::default(),
        }
    }

    /// The members as they are now: which of their addresses more than one of them lists.
    pub fn know(&self, members: &[Member]) {
        let mut once = HashSet::new();
        let mut shared = HashSet::new();
        for m in members {
            for a in m.api.iter().collect::<HashSet<_>>() {
                if !once.insert(a) {
                    shared.insert(a.clone());
                }
            }
        }
        *self.shared.lock().unwrap_or_else(PoisonError::into_inner) = shared;
    }

    /// Whether it is certain that the answer is `member`'s. `Err`: it isn't, or it is a refusal that may
    /// not be.
    fn of_member(
        &self,
        member: &Member,
        addr: &str,
        path: &str,
        status: StatusCode,
        body: &[u8],
    ) -> Result<bool, CallError> {
        #[derive(serde::Deserialize)]
        struct Named {
            node: String,
        }
        if status.is_success() && names_its_node(path) {
            let who = serde_json::from_slice::<Named>(body).map(|n| n.node);
            if who.as_deref().ok() != Some(member.node.as_str()) {
                return Err(CallError::Transport(format!(
                    "another node answered at {addr}"
                )));
            }
            return Ok(true);
        }
        let code = code_of(body);
        let shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        if refuses_token(status.as_u16(), &code) && shared.contains(addr) {
            return Err(CallError::RefusedBySome(status.as_u16(), code));
        }
        Ok(!shared.contains(addr))
    }

    /// One call to `member`: the status and the body. `timeout` is for each address.
    pub async fn call(
        &self,
        member: &Member,
        token: &str,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
        timeout: Duration,
    ) -> Result<(StatusCode, Bytes), CallError> {
        let a = self.ask(member, token, method, path, body, timeout).await?;
        Ok((a.status, a.body))
    }

    /// One call to `member`: the whole [`Answer`].
    pub async fn ask(
        &self,
        member: &Member,
        token: &str,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
        timeout: Duration,
    ) -> Result<Answer, CallError> {
        let tls = super::tls::client_config(&member.tls_pins, &self.extra_ca)
            .map_err(CallError::Transport)?;
        let remembered = self
            .last_ok
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&member.node)
            .cloned()
            .filter(|a| member.api.contains(a));
        let mut order: Vec<&String> = Vec::new();
        if let Some(r) = &remembered
            && let Some(a) = member.api.iter().find(|a| *a == r)
        {
            order.push(a);
        }
        order.extend(
            member
                .api
                .iter()
                .filter(|a| Some(*a) != remembered.as_ref()),
        );
        let mut last = CallError::Transport("the member lists no address".into());
        for addr in order {
            match tokio::time::timeout(
                timeout,
                self.once(addr, tls.clone(), token, method, path, body.clone()),
            )
            .await
            {
                Ok(Ok(r)) => {
                    let own = match self.of_member(member, addr, path, r.0, &r.1) {
                        Ok(own) => own,
                        Err(e) => {
                            last = e;
                            continue;
                        }
                    };
                    self.last_ok
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(member.node.clone(), addr.clone());
                    let (status, body, retry_after) = r;
                    return Ok(Answer {
                        status,
                        body,
                        retry_after,
                        own,
                    });
                }
                // A refusal says more than an address that doesn't answer.
                Ok(Err(_)) | Err(_) if matches!(last, CallError::RefusedBySome(..)) => {}
                Ok(Err(e)) => last = e,
                Err(_) => last = CallError::Transport("timed out".into()),
            }
        }
        Err(last)
    }

    async fn once(
        &self,
        origin: &str,
        tls: Arc<rustls::ClientConfig>,
        token: &str,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<(StatusCode, Bytes, Option<u64>), CallError> {
        let t = |e: &dyn std::fmt::Display| CallError::Transport(e.to_string());
        let tg = target(origin).ok_or_else(|| CallError::Transport("a bad address".into()))?;
        let tcp = TcpStream::connect((tg.host.as_str(), tg.port))
            .await
            .map_err(|e| t(&e))?;
        let host_header = if tg.host.contains(':') {
            format!("[{}]", tg.host)
        } else {
            tg.host.clone()
        };
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(http::header::HOST, host_header)
            .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
            .header(http::header::ACCEPT, "application/json")
            .header(
                http::header::USER_AGENT,
                concat!("wrendns-cmdb/", env!("CARGO_PKG_VERSION")),
            );
        if body.is_some() {
            req = req.header(http::header::CONTENT_TYPE, "application/json");
        }
        let req = req
            .body(Full::new(Bytes::from(body.unwrap_or_default())))
            .map_err(|e| t(&e))?;
        if tg.tls {
            let name = ServerName::try_from(tg.host.clone()).map_err(|e| t(&e))?;
            let s = TlsConnector::from(tls)
                .connect(name, tcp)
                .await
                .map_err(|e| t(&e))?;
            send(TokioIo::new(s), req).await
        } else {
            send(TokioIo::new(tcp), req).await
        }
    }
}

async fn send<I>(
    io: I,
    req: Request<Full<Bytes>>,
) -> Result<(StatusCode, Bytes, Option<u64>), CallError>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let t = |e: &dyn std::fmt::Display| CallError::Transport(e.to_string());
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
    let body = Limited::new(resp.into_body(), MAX_ANSWER)
        .collect()
        .await
        .map_err(|e| t(&e))?
        .to_bytes();
    driver.abort();
    Ok((status, body, retry_after))
}

/// The `code` of an error answer (at most 64 characters), for the reactions of section 7.14.5.
pub fn code_of(body: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("code")?.as_str().map(str::to_owned))
        .unwrap_or_default()
        .chars()
        .take(64)
        .collect()
}
