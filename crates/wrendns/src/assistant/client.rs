// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-904 (T59.2; ADR-1149 decision 2; design sections 3, 4, 5 and 10.4) - the streaming
//! Messages API client, on the node's own hyper 1 and rustls (ring) stack with the built-in web
//! roots (Q11: no new crate).
//!
//! - One request: `POST /v1/messages` with `stream: true`, `x-api-key`, `anthropic-version`
//!   [`API_VERSION`] and the fallback beta header. The key is put into the header at send time
//!   and is never logged, formatted or kept in an error.
//! - Sent only to `api.anthropic.com` over TLS, or, in tests and builds with the
//!   `assistant-test` feature, to a literal loopback address over plain HTTP. No other address
//!   can be named (design section 5 item 4).
//! - Redirects are never followed (a 3xx is an error). Proxy variables are never read: the
//!   client opens its own TCP connection, and this module reads no environment.
//! - Deadlines: [`IDLE`] with no bytes from the API ends the call, and so does the turn's
//!   deadline the caller passes. One event is at most 1 MiB (`sse::MAX_EVENT`) and one response
//!   at most [`MAX_RESPONSE`] of text, so a peer cannot grow the node's memory.
//! - Cancellation is dropping the future: the connection task is aborted with it.
//!
//! The stream is assembled into a [`Message`] whose content blocks are kept as the API sent
//! them (thinking signatures and `fallback` blocks included), so they can be passed back
//! unchanged.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde_json::{Map, Value};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use wrendns_filter::fetch::Resolve;
use zeroize::Zeroizing;

use super::price::Usage;
use super::sse;

/// The API version the node pins (design section 4, checked at T59.1 on 2026-12-18).
pub(crate) const API_VERSION: &str = "2026-10-21";
/// The refusal fallback's beta header (design section 4; that exact date).
pub(crate) const FALLBACK_BETA: &str = "server-side-fallback-2026-07-01";
/// The only host the key is sent to.
pub(crate) const HOST: &str = "api.anthropic.com";
/// No bytes from the API for this long ends the call (design section 10.4).
pub(crate) const IDLE: Duration = Duration::from_secs(60);
/// Connecting (resolving, TCP and TLS) takes at most this long.
const CONNECT: Duration = Duration::from_secs(10);
/// What one response may carry, all blocks together: every byte the assembler keeps (each
/// block's start, each delta's text, the usage) counts.
pub(crate) const MAX_RESPONSE: usize = 2 << 20;
/// The content blocks one response may carry.
pub(crate) const MAX_BLOCKS: usize = 512;
/// The part of an error body read.
const MAX_ERROR_BODY: usize = 64 << 10;

/// The owner's API key: zeroed when dropped, never printed.
pub(crate) struct ApiKey(Zeroizing<String>);

impl ApiKey {
    pub(crate) fn new(key: Zeroizing<String>) -> Self {
        Self(key)
    }
}

impl std::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ApiKey([redacted])")
    }
}

/// Where requests go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Endpoint {
    /// `https://api.anthropic.com`.
    Anthropic,
    /// A literal loopback address over plain HTTP: the fake model server.
    Loopback(SocketAddr),
}

impl Endpoint {
    /// From `[assistant]`'s base address: the fixed host, or a test build's literal loopback.
    pub(crate) fn from_base(base: &str) -> Result<Self, String> {
        if base == "https://api.anthropic.com" {
            return Ok(Self::Anthropic);
        }
        wrendns_config::assistant::loopback_base(base).map(Self::Loopback)
    }
}

/// An assembled response.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Message {
    pub id: String,
    /// The model that produced the message (a fallback's after a refusal).
    pub model: String,
    /// The content blocks, as the API sent them.
    pub content: Vec<Value>,
    pub stop_reason: Option<String>,
    pub stop_details: Option<Value>,
    pub usage: Usage,
    /// `usage.iterations`: kind (`message`, `fallback_message`), model, usage.
    pub iterations: Vec<(String, String, Usage)>,
    /// Indexes of `tool_use` blocks whose streamed input was not valid JSON (the call must not
    /// run).
    pub bad_tool_input: Vec<usize>,
}

/// Why a call failed.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum CallError {
    /// The API answered with an error status before streaming. `message` is masked.
    Status {
        status: u16,
        kind: String,
        code: Option<String>,
        message: String,
        retry_after: Option<Duration>,
    },
    /// A 3xx: never followed.
    Redirect(u16),
    /// Resolving, connecting or the TLS handshake failed, or the request could not be built:
    /// nothing was sent.
    Connect(String),
    /// The request was being sent, or was sent, and the connection failed before the response's
    /// status arrived. The API may have started the generation and billed it.
    Sent(String),
    /// The stream ended, broke, or sent an `error` event before `message_stop`; what had arrived.
    Cut { partial: Box<Message>, why: String },
    /// No bytes for [`IDLE`].
    Idle { partial: Box<Message> },
    /// The turn's deadline passed.
    Deadline { partial: Box<Message> },
    /// An event or the response passed its size limit.
    TooLarge { partial: Box<Message> },
}

impl Message {
    /// Whether the API has reported any token usage on this message (including `usage.iterations`).
    pub(crate) fn has_usage(&self) -> bool {
        !self.iterations.is_empty()
            || self.usage.input_tokens > 0
            || self.usage.cache_creation_input_tokens > 0
            || self.usage.cache_read_input_tokens > 0
            || self.usage.output_tokens > 0
    }
}

impl CallError {
    /// REQ: AGT-904 (design sections 4 and 12) - retried: 429 (unless it is Anthropic's spend
    /// cap) and 529. Nothing else is: 401, 402 and 403 never, 5xx other than 529 never (no retry
    /// storm), a cut stream never (its tool calls are not run; the person may Continue).
    pub(crate) fn retryable(&self) -> bool {
        match self {
            Self::Status {
                status: 429, code, ..
            } => code.as_deref() != Some("enforced_spend_limit_reached"),
            Self::Status { status: 529, .. } => true,
            _ => false,
        }
    }

    /// Whether the call may have been billed: a request that may have reached the API and a
    /// stream that started and did not finish settle at reported usage if available, otherwise
    /// keeping their whole reservation (design section 9).
    /// Only a failure before anything was sent ([`Self::Connect`], [`Self::Redirect`]) or an
    /// error status the API answered with is known not to be billed.
    pub(crate) fn maybe_billed(&self) -> bool {
        matches!(
            self,
            Self::Sent(_)
                | Self::Cut { .. }
                | Self::Idle { .. }
                | Self::Deadline { .. }
                | Self::TooLarge { .. }
        )
    }

    /// The partial message assembled before the stream stopped, when one was started.
    pub(crate) fn partial(&self) -> Option<&Message> {
        match self {
            Self::Cut { partial, .. }
            | Self::Idle { partial }
            | Self::Deadline { partial }
            | Self::TooLarge { partial } => Some(partial),
            Self::Status { .. } | Self::Redirect(_) | Self::Connect(_) | Self::Sent(_) => None,
        }
    }
}

/// The client. Cheap to clone.
#[derive(Clone)]
pub(crate) struct Client {
    endpoint: Endpoint,
    resolver: Arc<dyn Resolve>,
    tls: Arc<rustls::ClientConfig>,
    idle: Duration,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

/// Aborts the connection task when the call's future is dropped (cancellation).
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Client {
    /// The client for `endpoint`: the built-in web roots, no extra CA, no insecure option.
    pub(crate) fn new(endpoint: Endpoint, resolver: Arc<dyn Resolve>) -> Result<Self, String> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            endpoint,
            resolver,
            tls: Arc::new(cfg),
            idle: IDLE,
        })
    }

    /// A shorter idle limit, for tests.
    #[cfg(test)]
    pub(crate) fn with_idle(mut self, idle: Duration) -> Self {
        self.idle = idle;
        self
    }

    /// Sends one request body (JSON, already holding `"stream": true`) and assembles the stream.
    /// `on_event` sees each event as it arrives (for the browser's stream in T59.3), masked first
    /// ([`super::mask::mask_event`]): the key sent and any `sk-ant-` key never reach it, and an
    /// `error` event's text is masked as a returned error's is.
    #[allow(clippy::too_many_lines)] // connect, send, read the stream: one call's path
    pub(crate) async fn send(
        &self,
        key: &ApiKey,
        body: Bytes,
        deadline: Instant,
        observed: Option<&std::sync::atomic::AtomicU64>,
        on_event: &mut (dyn FnMut(&sse::Event) + Send),
    ) -> Result<Message, CallError> {
        let start = Instant::now().min(deadline);
        let connect_by = (start + CONNECT).min(deadline);
        let (mut sender, _conn) = match tokio::time::timeout_at(connect_by, self.connect()).await {
            Ok(r) => r?,
            Err(_) => return Err(CallError::Connect("connecting timed out".into())),
        };
        let host = match self.endpoint {
            Endpoint::Anthropic => HOST.to_owned(),
            Endpoint::Loopback(a) => a.to_string(),
        };
        let mut req = Request::builder()
            .method("POST")
            .uri("/v1/messages")
            .header("host", host)
            .header("content-type", "application/json")
            .header("accept", "text/event-stream")
            .header("anthropic-version", API_VERSION)
            .header("anthropic-beta", FALLBACK_BETA)
            .header("user-agent", concat!("wrendns/", env!("CARGO_PKG_VERSION")))
            .body(Full::new(body))
            .map_err(|e| CallError::Connect(format!("request: {e}")))?;
        let mut value = http::HeaderValue::from_str(key.0.as_str()).map_err(|_| {
            CallError::Connect("the API key holds a character a header can't".into())
        })?;
        value.set_sensitive(true);
        req.headers_mut().insert("x-api-key", value);
        let idle = self.idle;
        let first_by = (Instant::now() + idle).min(deadline);
        let resp = match tokio::time::timeout_at(first_by, sender.send_request(req)).await {
            Ok(Ok(r)) => r,
            // REQ: AGT-904 (design section 9) - the body may have been written: maybe billed.
            Ok(Err(e)) => return Err(CallError::Sent(format!("sending: {e}"))),
            Err(_) => {
                let partial = Box::default();
                return Err(if first_by >= deadline {
                    CallError::Deadline { partial }
                } else {
                    CallError::Idle { partial }
                });
            }
        };
        let status = resp.status();
        if status.is_redirection() {
            return Err(CallError::Redirect(status.as_u16()));
        }
        if status != StatusCode::OK {
            let retry_after = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok())
                .map(Duration::from_secs);
            let body = read_capped(resp.into_body(), MAX_ERROR_BODY, deadline).await;
            return Err(status_error(status.as_u16(), &body, retry_after, key));
        }
        let mut body = resp.into_body();
        let mut reader = sse::Reader::default();
        let mut acc = Assembler::default();
        let mut events = Vec::new();
        loop {
            let by = (Instant::now() + idle).min(deadline);
            let frame = match tokio::time::timeout_at(by, body.frame()).await {
                Ok(Some(Ok(f))) => f,
                Ok(Some(Err(e))) => {
                    return Err(CallError::Cut {
                        partial: Box::new(acc.msg),
                        why: format!("the stream broke: {e}"),
                    });
                }
                Ok(None) => {
                    return Err(CallError::Cut {
                        partial: Box::new(acc.msg),
                        why: "the stream ended before message_stop".into(),
                    });
                }
                Err(_) => {
                    let partial = Box::new(acc.msg);
                    return Err(if by >= deadline {
                        CallError::Deadline { partial }
                    } else {
                        CallError::Idle { partial }
                    });
                }
            };
            let Ok(data) = frame.into_data() else {
                continue;
            };
            if let Err(e) = reader.feed(&data, &mut events) {
                return Err(match e {
                    sse::SseError::TooLarge => CallError::TooLarge {
                        partial: Box::new(acc.msg),
                    },
                    sse::SseError::NotUtf8 => CallError::Cut {
                        partial: Box::new(acc.msg),
                        why: "the stream was not UTF-8".into(),
                    },
                });
            }
            for ev in events.drain(..) {
                let step = acc.apply(&ev);
                if let Some(obs) = observed
                    && acc.msg.has_usage()
                {
                    let nanos = super::price::response_cost(
                        &acc.msg.model,
                        &acc.msg.usage,
                        &acc.msg.iterations,
                    )
                    .nanos;
                    obs.store(nanos, std::sync::atomic::Ordering::Release);
                }
                on_event(&super::mask::mask_event(&ev, key.0.as_str()));
                match step {
                    Step::More => {}
                    Step::Done => return Ok(acc.finish()),
                    Step::Error(why) => {
                        return Err(CallError::Cut {
                            partial: Box::new(acc.msg),
                            why: super::mask::mask_key(&why, key.0.as_str()),
                        });
                    }
                    Step::TooLarge => {
                        return Err(CallError::TooLarge {
                            partial: Box::new(acc.msg),
                        });
                    }
                }
            }
        }
    }

    /// Opens the connection: the fixed host over TLS, or the loopback address over plain TCP.
    async fn connect(
        &self,
    ) -> Result<
        (
            hyper::client::conn::http1::SendRequest<Full<Bytes>>,
            AbortOnDrop,
        ),
        CallError,
    > {
        match self.endpoint {
            Endpoint::Loopback(addr) => {
                let tcp = TcpStream::connect(addr)
                    .await
                    .map_err(|e| CallError::Connect(e.to_string()))?;
                handshake(TokioIo::new(tcp)).await
            }
            Endpoint::Anthropic => {
                let ips = self
                    .resolver
                    .resolve(HOST)
                    .await
                    .map_err(CallError::Connect)?;
                let mut last = String::from("no address for the model service");
                for ip in ips {
                    match TcpStream::connect(SocketAddr::new(ip, 443)).await {
                        Ok(tcp) => {
                            let name = ServerName::try_from(HOST)
                                .map_err(|e| CallError::Connect(e.to_string()))?;
                            let tls = TlsConnector::from(Arc::clone(&self.tls))
                                .connect(name, tcp)
                                .await
                                .map_err(|e| CallError::Connect(format!("TLS: {e}")))?;
                            return handshake(TokioIo::new(tls)).await;
                        }
                        Err(e) => last = e.to_string(),
                    }
                }
                Err(CallError::Connect(last))
            }
        }
    }
}

async fn handshake<T>(
    io: TokioIo<T>,
) -> Result<
    (
        hyper::client::conn::http1::SendRequest<Full<Bytes>>,
        AbortOnDrop,
    ),
    CallError,
>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| CallError::Connect(format!("HTTP: {e}")))?;
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok((sender, AbortOnDrop(task)))
}

/// Reads at most `cap` bytes of a body (an error body), before the deadline.
async fn read_capped(mut body: hyper::body::Incoming, cap: usize, deadline: Instant) -> Vec<u8> {
    let mut out = Vec::new();
    while out.len() < cap {
        match tokio::time::timeout_at(deadline.min(Instant::now() + CONNECT), body.frame()).await {
            Ok(Some(Ok(f))) => {
                if let Ok(d) = f.into_data() {
                    let room = cap - out.len();
                    out.extend_from_slice(&d[..d.len().min(room)]);
                }
            }
            _ => break,
        }
    }
    out
}

/// The API's error body (`{"type":"error","error":{"type":...,"message":...}}`), masked: key
/// shapes, `x-api-key` lines, and the very key that was sent, wherever it appears.
fn status_error(
    status: u16,
    body: &[u8],
    retry_after: Option<Duration>,
    key: &ApiKey,
) -> CallError {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let e = &v["error"];
    let masked = |t: &str| super::mask::mask_key(t, key.0.as_str());
    let kind = masked(e["type"].as_str().unwrap_or(""));
    let code = e["details"]["error_code"].as_str().map(masked);
    let message = masked(e["message"].as_str().unwrap_or(""));
    CallError::Status {
        status,
        kind,
        code,
        message,
        retry_after,
    }
}

enum Step {
    More,
    Done,
    Error(String),
    TooLarge,
}

/// Builds a [`Message`] from stream events.
#[derive(Default)]
struct Assembler {
    msg: Message,
    /// The streamed JSON of each open `tool_use` block, by content index.
    partial_json: std::collections::BTreeMap<usize, String>,
    size: usize,
}

impl Assembler {
    #[allow(clippy::too_many_lines)] // one arm per event type
    fn apply(&mut self, ev: &sse::Event) -> Step {
        let Ok(v) = serde_json::from_str::<Value>(&ev.data) else {
            return if ev.event == "ping" {
                Step::More
            } else {
                Step::Error(format!("an event that is not JSON: {}", ev.event))
            };
        };
        let kind = v["type"].as_str().unwrap_or(ev.event.as_str());
        // REQ: AGT-904 - every event the assembler keeps part of counts towards the bound (a
        // block's start, the message's start and its usage); deltas count their text below.
        if matches!(
            kind,
            "message_start" | "content_block_start" | "message_delta"
        ) {
            self.size += ev.data.len();
            if self.size > MAX_RESPONSE {
                return Step::TooLarge;
            }
        }
        match kind {
            "message_start" => {
                let m = &v["message"];
                m["id"].as_str().unwrap_or("").clone_into(&mut self.msg.id);
                m["model"]
                    .as_str()
                    .unwrap_or("")
                    .clone_into(&mut self.msg.model);
                merge_usage(&mut self.msg.usage, &m["usage"]);
            }
            "content_block_start" => {
                let Some(i) = index(&v) else {
                    return Step::Error("a block without an index".into());
                };
                if i != self.msg.content.len() {
                    return Step::Error(format!("block {i} out of order"));
                }
                if i >= MAX_BLOCKS {
                    return Step::TooLarge;
                }
                self.msg.content.push(v["content_block"].clone());
                if v["content_block"]["type"] == "tool_use" {
                    self.partial_json.insert(i, String::new());
                }
            }
            "content_block_delta" => {
                let Some(i) = index(&v) else {
                    return Step::Error("a delta without an index".into());
                };
                let d = &v["delta"];
                let piece = match d["type"].as_str() {
                    Some("text_delta") => Some(("text", d["text"].as_str())),
                    Some("thinking_delta") => Some(("thinking", d["thinking"].as_str())),
                    Some("signature_delta") => Some(("signature", d["signature"].as_str())),
                    Some("input_json_delta") => {
                        let p = d["partial_json"].as_str().unwrap_or("");
                        self.size += p.len();
                        if self.size > MAX_RESPONSE {
                            return Step::TooLarge;
                        }
                        if let Some(buf) = self.partial_json.get_mut(&i) {
                            buf.push_str(p);
                        }
                        None
                    }
                    _ => None, // unknown deltas are ignored (the versioning policy)
                };
                if let Some((field, Some(text))) = piece {
                    self.size += text.len();
                    if self.size > MAX_RESPONSE {
                        return Step::TooLarge;
                    }
                    let Some(Value::Object(block)) = self.msg.content.get_mut(i) else {
                        return Step::Error(format!("a delta for block {i}, which never started"));
                    };
                    append(block, field, text);
                }
            }
            "content_block_stop" => {
                let Some(i) = index(&v) else {
                    return Step::Error("a stop without an index".into());
                };
                if let Some(json) = self.partial_json.remove(&i) {
                    let input = if json.trim().is_empty() {
                        Some(Value::Object(Map::new()))
                    } else {
                        serde_json::from_str::<Value>(&json)
                            .ok()
                            .filter(Value::is_object)
                    };
                    match (input, self.msg.content.get_mut(i)) {
                        (Some(input), Some(Value::Object(block))) => {
                            block.insert("input".into(), input);
                        }
                        _ => self.msg.bad_tool_input.push(i),
                    }
                }
            }
            "message_delta" => {
                let d = &v["delta"];
                if let Some(r) = d["stop_reason"].as_str() {
                    self.msg.stop_reason = Some(r.to_owned());
                }
                if !d["stop_details"].is_null() {
                    self.msg.stop_details = Some(d["stop_details"].clone());
                }
                // Cumulative counts: the last value wins (design section 4).
                merge_usage(&mut self.msg.usage, &v["usage"]);
                if let Some(its) = v["usage"]["iterations"].as_array() {
                    self.msg.iterations = its
                        .iter()
                        .map(|it| {
                            (
                                it["type"].as_str().unwrap_or("").to_owned(),
                                it["model"].as_str().unwrap_or("").to_owned(),
                                serde_json::from_value(it.clone()).unwrap_or_default(),
                            )
                        })
                        .collect();
                }
            }
            "message_stop" => return Step::Done,
            "error" => {
                let e = &v["error"];
                return Step::Error(format!(
                    "the model service sent an error: {} {}",
                    e["type"].as_str().unwrap_or(""),
                    super::mask::mask(e["message"].as_str().unwrap_or(""))
                ));
            }
            _ => {} // `ping` and event types added later
        }
        Step::More
    }

    fn finish(mut self) -> Message {
        // A tool call whose block never stopped is not runnable.
        let open: Vec<usize> = self.partial_json.keys().copied().collect();
        self.msg.bad_tool_input.extend(open);
        self.msg
    }
}

fn index(v: &Value) -> Option<usize> {
    v["index"].as_u64().and_then(|i| usize::try_from(i).ok())
}

fn append(block: &mut Map<String, Value>, field: &str, text: &str) {
    match block.get_mut(field) {
        Some(Value::String(s)) => s.push_str(text),
        _ => {
            block.insert(field.to_owned(), Value::String(text.to_owned()));
        }
    }
}

fn merge_usage(u: &mut Usage, v: &Value) {
    let take = |k: &str, into: &mut u64| {
        if let Some(n) = v[k].as_u64() {
            *into = n;
        }
    };
    take("input_tokens", &mut u.input_tokens);
    take(
        "cache_creation_input_tokens",
        &mut u.cache_creation_input_tokens,
    );
    take("cache_read_input_tokens", &mut u.cache_read_input_tokens);
    take("output_tokens", &mut u.output_tokens);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agt_904_client_reads_no_environment_and_follows_no_redirect() {
        // Proxy variables (`HTTPS_PROXY` and the rest) are never read: nothing in this module
        // reads the environment. A test, so a later edit that does fails here.
        let src = include_str!("client.rs");
        let (code, _) = src.split_once("#[cfg(test)]\nmod tests").unwrap();
        assert!(
            !code.contains("env::var"),
            "the client reads no environment"
        );
        assert!(!code.contains("LOCATION"), "the client follows no redirect");
    }

    #[test]
    fn agt_904_endpoint_is_the_fixed_host_or_a_literal_loopback() {
        assert_eq!(
            Endpoint::from_base("https://api.anthropic.com"),
            Ok(Endpoint::Anthropic)
        );
        assert!(matches!(
            Endpoint::from_base("http://127.0.0.1:9"),
            Ok(Endpoint::Loopback(_))
        ));
        assert!(Endpoint::from_base("https://evil.example").is_err());
        assert!(Endpoint::from_base("http://localhost:9").is_err());
        assert_eq!(
            format!("{:?}", ApiKey::new(Zeroizing::new("sk-ant-x".into()))),
            "ApiKey([redacted])"
        );
    }

    #[test]
    fn agt_904_retry_rules() {
        let st = |status, code: Option<&str>| CallError::Status {
            status,
            kind: String::new(),
            code: code.map(str::to_owned),
            message: String::new(),
            retry_after: None,
        };
        assert!(st(429, None).retryable());
        assert!(!st(429, Some("enforced_spend_limit_reached")).retryable());
        assert!(st(529, None).retryable());
        for s in [400, 401, 402, 403, 404, 500, 504] {
            assert!(!st(s, None).retryable(), "{s}");
        }
        assert!(!CallError::Redirect(307).retryable());
        assert!(
            CallError::Idle {
                partial: Box::default()
            }
            .maybe_billed()
        );
        assert!(!st(429, None).maybe_billed());
    }

    #[test]
    fn agt_904_status_error_is_masked() {
        let e = status_error(
            401,
            br#"{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key: sk-ant-abc"}}"#,
            None,
            &ApiKey::new(Zeroizing::new("unused-key-value".into())),
        );
        let CallError::Status { kind, message, .. } = e else {
            panic!()
        };
        assert_eq!(kind, "authentication_error");
        assert!(!message.contains("abc"), "{message}");
        let e = status_error(
            429,
            br#"{"type":"error","error":{"type":"rate_limit_error","message":"cap","details":{"error_code":"enforced_spend_limit_reached"}}}"#,
            Some(Duration::from_secs(3)),
            &ApiKey::new(Zeroizing::new("unused-key-value".into())),
        );
        assert!(!e.retryable());
    }
}
