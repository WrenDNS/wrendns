// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906, CLU-004 (T31.27, T31.28; ADR-1121 point 18, §8.3–§8.14) — Stage 2 pass-through
//! proxy under `/c/<id>/p/<pass>/` (browser) and `/c/<id>/a/` (API clients), dispatched before
//! the Axum router and sealed through [`seal::seal`] as its sole exit.
//!
//! All upstream DNS resolution, address-class verification, TLS handshakes, Ed25519
//! `WrenDNS-Assertion` signing, and body streaming run on the dedicated lowered-priority
//! `wrendns-companion` thread. DNS answering never waits on a companion (`CLU-004`).

pub(crate) mod pass;
pub(crate) mod seal;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::{Method, Request, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http_body_util::BodyExt as _;
use hyper::body::Frame;
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio_rustls::TlsConnector;
use wrendns_api::auth::routes::{is_https, is_strict_loopback, remote};
use wrendns_api::auth::{Role, ThroughTunnel, companion_sid};
use wrendns_config::companion::{CompanionConfig, parse_upstream};
use wrendns_telemetry::prom::PromWriter;

use crate::companion_keys::{
    ASSERTION_TTL_SECS, AssertionClaims, ensure_registry_id, node_name_of, random_id_22,
    verify_shell_origin,
};
use crate::companions::{PinnedVerifier, host_header_for, member_ips_of, resolve_target_ips};
use crate::http::Sources;

use self::pass::{PassLookupError, PassStore};
use self::seal::{
    ALLOWED_BROWSER_REQUEST_HEADERS, ALLOWED_CLIENT_REQUEST_HEADERS, SealContext, Sealed,
    node_error_response, seal, validate_raw_subpath,
};

/// Concurrency, size, and timeout bounds (§8.3, §8.7).
const MAX_URL_BYTES: usize = 8 * 1024;
const MAX_REQ_HEADER_BYTES: usize = 16 * 1024;
const MAX_RESP_HEADER_BYTES: usize = 32 * 1024;
const MAX_REQ_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_RESP_BODY_BYTES: u64 = 128 * 1024 * 1024;
const CHUNK_CAP_BYTES: usize = 16 * 1024;
const BODY_CHANNEL_SLOTS: usize = 4;
const UPSTREAM_READ_BUF_CAP: usize = 64 * 1024;

const MAX_PER_PASS: usize = 6;
const MAX_PER_COMPANION: usize = 24;
const MAX_PER_NODE: usize = 32;
const MAX_NODE_QUEUE: usize = 64;
const MAX_RELAY_CONCURRENT: usize = 12;
const MAX_SSE_PER_PASS: usize = 1;
const MAX_SSE_PER_NODE: usize = 8;

const PASS_WAIT_TIMEOUT: Duration = Duration::from_secs(2);
const NODE_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const CHUNK_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const SSE_IDLE_TIMEOUT: Duration = Duration::from_secs(45);
const EXCHANGE_MAX_DURATION: Duration = Duration::from_mins(15);

/// Token bucket per companion per direction: 8 MiB/s, burst 16 MiB (§8.7).
const BUCKET_RATE_BPS: f64 = 8.0 * 1024.0 * 1024.0;
const BUCKET_BURST_BYTES: f64 = 16.0 * 1024.0 * 1024.0;

/// Allowed `Sec-Fetch-Dest` values on `/c/<id>/p/<pass>/` (§8.3).
const ALLOWED_FETCH_DESTS: &[&str] = &[
    "iframe", "empty", "script", "style", "font", "image", "audio", "video", "track", "manifest",
];

/// Returns true iff `raw_path` (before any percent-decoding) must be intercepted by the `/c/`
/// pre-router choke point and NEVER enter the Axum router (§8.6).
#[must_use]
pub(crate) fn is_companion_proxy_path(raw_path: &str) -> bool {
    raw_path == "/c" || raw_path.starts_with("/c/")
}

#[derive(Debug)]
struct TokenBucket {
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    fn new() -> Self {
        Self {
            tokens: BUCKET_BURST_BYTES,
            last: Instant::now(),
        }
    }

    fn take(&mut self, bytes: usize) -> Duration {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * BUCKET_RATE_BPS).min(BUCKET_BURST_BYTES);
        #[allow(clippy::cast_precision_loss)]
        let need = bytes as f64;
        if self.tokens >= need {
            self.tokens -= need;
            Duration::ZERO
        } else {
            let deficit = need - self.tokens;
            self.tokens = 0.0;
            Duration::from_secs_f64((deficit / BUCKET_RATE_BPS).min(5.0))
        }
    }
}

/// REQ: API-906 (T31.27, §8.3, §8.7) — Shared per-node Stage 2 pass-through state.
#[derive(Debug)]
pub(crate) struct ProxyState {
    pub(crate) passes: PassStore,
    node_in_flight: Arc<Semaphore>,
    node_queue: Arc<AtomicUsize>,
    relay_in_flight: Arc<Semaphore>,
    per_pass: Mutex<HashMap<u64, Arc<Semaphore>>>,
    per_companion: Mutex<HashMap<String, Arc<Semaphore>>>,
    sse_node: Arc<Semaphore>,
    sse_per_pass: Mutex<HashMap<u64, Arc<Semaphore>>>,
    buckets_in: Mutex<HashMap<String, TokenBucket>>,
    buckets_out: Mutex<HashMap<String, TokenBucket>>,
    pub(crate) proxied_total: AtomicU64,
    pub(crate) proxied_errors: AtomicU64,
    pub(crate) set_cookie_drops: Arc<AtomicU64>,
    pub(crate) bad_csp_drops: Arc<AtomicU64>,
    #[cfg(test)]
    pub(crate) test_upstreams: Mutex<HashMap<String, SocketAddr>>,
}

impl Default for ProxyState {
    fn default() -> Self {
        Self::new()
    }
}

impl ProxyState {
    pub(crate) fn new() -> Self {
        Self {
            passes: PassStore::new(),
            node_in_flight: Arc::new(Semaphore::new(MAX_PER_NODE)),
            node_queue: Arc::new(AtomicUsize::new(0)),
            relay_in_flight: Arc::new(Semaphore::new(MAX_RELAY_CONCURRENT)),
            per_pass: Mutex::new(HashMap::new()),
            per_companion: Mutex::new(HashMap::new()),
            sse_node: Arc::new(Semaphore::new(MAX_SSE_PER_NODE)),
            sse_per_pass: Mutex::new(HashMap::new()),
            buckets_in: Mutex::new(HashMap::new()),
            buckets_out: Mutex::new(HashMap::new()),
            proxied_total: AtomicU64::new(0),
            proxied_errors: AtomicU64::new(0),
            set_cookie_drops: Arc::new(AtomicU64::new(0)),
            bad_csp_drops: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            test_upstreams: Mutex::new(HashMap::new()),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_test_upstream(&self, companion_id: &str, addr: SocketAddr) {
        self.test_upstreams
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(companion_id.to_owned(), addr);
    }

    fn pass_semaphore(&self, pass_id: u64) -> Arc<Semaphore> {
        let mut map = self.per_pass.lock().unwrap_or_else(PoisonError::into_inner);
        if map.len() > 2048 {
            map.retain(|_, v| Arc::strong_count(v) > 1);
        }
        Arc::clone(
            map.entry(pass_id)
                .or_insert_with(|| Arc::new(Semaphore::new(MAX_PER_PASS))),
        )
    }

    fn companion_semaphore(&self, companion_id: &str) -> Arc<Semaphore> {
        let mut map = self
            .per_companion
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Arc::clone(
            map.entry(companion_id.to_owned())
                .or_insert_with(|| Arc::new(Semaphore::new(MAX_PER_COMPANION))),
        )
    }

    fn sse_pass_semaphore(&self, pass_id: u64) -> Arc<Semaphore> {
        let mut map = self
            .sse_per_pass
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if map.len() > 2048 {
            map.retain(|_, v| Arc::strong_count(v) > 1);
        }
        Arc::clone(
            map.entry(pass_id)
                .or_insert_with(|| Arc::new(Semaphore::new(MAX_SSE_PER_PASS))),
        )
    }

    fn throttle_delay(&self, outbound: bool, companion_id: &str, bytes: usize) -> Duration {
        let lock = if outbound {
            &self.buckets_out
        } else {
            &self.buckets_in
        };
        let mut map = lock.lock().unwrap_or_else(PoisonError::into_inner);
        map.entry(companion_id.to_owned())
            .or_insert_with(TokenBucket::new)
            .take(bytes)
    }

    /// Renders Stage 2 companion proxy metrics when companions are configured.
    pub(crate) fn render_metrics(&self, w: &mut PromWriter) {
        w.family(
            "wrendns_companion_proxy_requests_total",
            "counter",
            "Total Stage 2 companion pass-through requests handled.",
        );
        w.sample(
            "wrendns_companion_proxy_requests_total",
            &[],
            self.proxied_total.load(Ordering::Relaxed),
        );
        w.family(
            "wrendns_companion_proxy_errors_total",
            "counter",
            "Total Stage 2 companion pass-through errors.",
        );
        w.sample(
            "wrendns_companion_proxy_errors_total",
            &[],
            self.proxied_errors.load(Ordering::Relaxed),
        );
        w.family(
            "wrendns_companion_proxy_dropped_headers_total",
            "counter",
            "Disallowed companion response headers dropped by the /c/ seal.",
        );
        w.sample(
            "wrendns_companion_proxy_dropped_headers_total",
            &[("header", "set_cookie")],
            self.set_cookie_drops.load(Ordering::Relaxed),
        );
        w.sample(
            "wrendns_companion_proxy_dropped_headers_total",
            &[("header", "malformed_csp")],
            self.bad_csp_drops.load(Ordering::Relaxed),
        );
    }
}

struct QueueGuard(Arc<AtomicUsize>);
impl Drop for QueueGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct ProxyPermits {
    _pass: Option<OwnedSemaphorePermit>,
    _relay: Option<OwnedSemaphorePermit>,
    _companion: OwnedSemaphorePermit,
    _node: OwnedSemaphorePermit,
}

struct SsePermits {
    _pass: Option<OwnedSemaphorePermit>,
    _node: OwnedSemaphorePermit,
}

/// Bounded streaming `http_body::Body` over an `mpsc::Receiver<Result<Bytes, io::Error>>`.
/// Propagating `Err(io::Error)` causes hyper to abort the response mid-stream so `fetch` rejects
/// on truncated or oversized bodies (§8.7).
struct ChannelBody {
    rx: mpsc::Receiver<Result<Bytes, io::Error>>,
    _permits: Option<ProxyPermits>,
    _sse: Option<SsePermits>,
}

impl hyper::body::Body for ChannelBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Ok(bytes))) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e))),
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn request_header_bytes(headers: &HeaderMap) -> usize {
    headers
        .iter()
        .map(|(k, v)| k.as_str().len() + v.as_bytes().len() + 4)
        .sum()
}

fn origin_is_null(headers: &HeaderMap) -> bool {
    headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("null"))
}

fn is_iframe_doc_request(headers: &HeaderMap) -> bool {
    headers
        .get("sec-fetch-dest")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("iframe"))
}

/// REQ: API-906 (T31.27, §8.6) — Sealed 404 for listeners that never serve companions (guarded
/// confirmation listener, metrics listener, or unrecognized `/c/...` forms).
pub(crate) fn sealed_404(req_headers: &HeaderMap, shell_origin: Option<String>) -> Sealed {
    let ctx = SealContext {
        shell_origin,
        origin_is_null: origin_is_null(req_headers),
        prefix: None,
        upstream_origin: None,
        request_path: "/c".to_owned(),
        is_node_generated: true,
        proxy_error: None,
        set_cookie_drops: None,
        bad_csp_drops: None,
    };
    let resp = (
        StatusCode::NOT_FOUND,
        [(header::CONTENT_TYPE, "application/json")],
        r#"{"error":"not found","code":"not_found"}"#,
    )
        .into_response();
    seal(resp, &ctx)
}

enum ParsedCPath<'a> {
    Browser {
        id: &'a str,
        pass: &'a str,
        subpath: &'a str,
    },
    Client {
        id: &'a str,
        subpath: &'a str,
    },
}

fn parse_c_path(raw_path: &str) -> Option<ParsedCPath<'_>> {
    let rest = raw_path.strip_prefix("/c/")?;
    let (id, after_id) = rest.split_once('/')?;
    if !wrendns_config::companion::valid_companion_id(id) {
        return None;
    }
    if let Some(after_p) = after_id.strip_prefix("p/") {
        let (pass, subpath) = match after_p.split_once('/') {
            Some((p, sub)) => (p, sub),
            None => (after_p, ""),
        };
        if pass.is_empty() {
            return None;
        }
        Some(ParsedCPath::Browser { id, pass, subpath })
    } else if let Some(after_a) = after_id.strip_prefix("a/") {
        Some(ParsedCPath::Client {
            id,
            subpath: after_a,
        })
    } else if after_id == "a" {
        Some(ParsedCPath::Client { id, subpath: "" })
    } else {
        None
    }
}

fn is_blocked_path(upstream_path: &str, blocked: &[wrendns_config::SafeString]) -> bool {
    for raw in blocked {
        let prefix = raw.as_str().trim_end_matches('/');
        if prefix.is_empty() {
            continue;
        }
        if upstream_path == prefix {
            return true;
        }
        if let Some(rest) = upstream_path.strip_prefix(prefix)
            && rest.starts_with('/')
        {
            return true;
        }
    }
    false
}

fn is_allowed_method(m: &Method) -> bool {
    matches!(
        *m,
        Method::GET
            | Method::HEAD
            | Method::POST
            | Method::PUT
            | Method::PATCH
            | Method::DELETE
            | Method::OPTIONS
    )
}

fn base_ctx(
    src: &Sources,
    headers: &HeaderMap,
    shell_origin: Option<String>,
    req_path: &str,
) -> SealContext {
    SealContext {
        shell_origin,
        origin_is_null: origin_is_null(headers),
        prefix: None,
        upstream_origin: None,
        request_path: req_path.to_owned(),
        is_node_generated: false,
        proxy_error: None,
        set_cookie_drops: Some(Arc::clone(&src.companions.proxy.set_cookie_drops)),
        bad_csp_drops: Some(Arc::clone(&src.companions.proxy.bad_csp_drops)),
    }
}

/// Assertion identity inputs resolved on `wrendns-rt` before handing the request to the
/// `wrendns-companion` thread (where the actual Ed25519 signature is computed right before write).
struct AssertionSeed {
    companion_id: String,
    via: &'static str,
    kind: &'static str,
    tenant: Option<String>,
    sub: String,
    name: Option<String>,
    email: Option<String>,
    cip: Option<String>,
    role: Role,
    /// REQ: API-004, API-906 (T36.3; ADR-1121 point 13) — sorted `"<kind>:<verb>"` strings for
    /// custom roles (empty for built-in presets).
    perms: Vec<String>,
    amr: Option<Vec<String>>,
    auth_time: Option<u64>,
    session_hash: Option<Vec<u8>>,
    htm: String,
    htu: String,
}

/// REQ: API-906, CLU-004 (T31.27, T31.28, §8.3–§8.14) — THE PRE-ROUTER `/c/` ENTRY POINT.
///
/// Called directly by `api_tls::http1`, `http::serve_api`, and the cloud relay UI acceptor BEFORE
/// requests ever reach Axum's router. Every return path yields [`Sealed`].
#[allow(clippy::too_many_lines)] // sequential security gates matching §8.3–§8.7 in spec order
pub(crate) async fn handle_c_request(
    src: Arc<Sources>,
    peer: SocketAddr,
    tls: bool,
    relayed: bool,
    mut req: Request<Body>,
) -> Sealed {
    let raw_path = req.uri().path().to_owned();
    let raw_query = req.uri().query().map(str::to_owned);
    let headers = req.headers().clone();
    let method = req.method().clone();
    let null_ctx = base_ctx(&src, &headers, None, &raw_path);

    // 1. `[api]` client allow-list (skipped by router bypass, so enforced here first, §8.6).
    if !relayed && !wrendns_policy::is_allowed(&src.allowed.load(), peer.ip()) {
        return node_error_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "client address is not in [access] allowed_networks",
            None,
            false,
            &null_ctx,
        );
    }

    // 2. Request header & URL size caps (§8.7).
    if request_header_bytes(&headers) > MAX_REQ_HEADER_BYTES {
        return node_error_response(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "bad_request",
            "request headers exceed 16 KiB limit",
            None,
            false,
            &null_ctx,
        );
    }
    let full_pq_len = req
        .uri()
        .path_and_query()
        .map_or(raw_path.len(), |pq| pq.as_str().len());
    if full_pq_len > MAX_URL_BYTES {
        return node_error_response(
            StatusCode::URI_TOO_LONG,
            "bad_path",
            "request URL exceeds 8 KiB limit",
            None,
            false,
            &null_ctx,
        );
    }

    // Attach peer / TLS / tunnel markers so `is_https`, `is_strict_loopback`, and `remote()`
    // behave identically to the API router.
    req.extensions_mut().insert(ConnectInfo(peer));
    if tls {
        req.extensions_mut()
            .insert(wrendns_api::auth::routes::TlsConnection);
    }
    if relayed {
        req.extensions_mut().insert(ThroughTunnel);
    }

    let Some(auth) = src.auth.get().cloned() else {
        return node_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "companion_unreachable",
            "authentication service is not ready",
            None,
            false,
            &null_ctx,
        );
    };
    let https = is_https(&auth, req.extensions(), &headers);
    let loopback = is_strict_loopback(&auth, req.extensions(), &headers);
    let host_hdr = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    // 3. Verified shell-origin `Host` check -> 421 `misdirected_request` with `frame-ancestors 'none'` (§8.6).
    let Some(shell_origin) = verify_shell_origin(&src, host_hdr, https, relayed) else {
        return node_error_response(
            StatusCode::MISDIRECTED_REQUEST,
            "misdirected_request",
            "request Host is not one of this node's shell origins",
            None,
            false,
            &null_ctx,
        );
    };
    let mut ctx = base_ctx(&src, &headers, Some(shell_origin.clone()), &raw_path);

    // 4. Method allow-list & `Upgrade` refusal (§8.4, §8.7).
    if !is_allowed_method(&method) {
        return node_error_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            "HTTP method is not allowed on companion pass-through",
            None,
            false,
            &ctx,
        );
    }
    if headers.contains_key(header::UPGRADE)
        || headers
            .get(header::CONNECTION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.to_ascii_lowercase().contains("upgrade"))
    {
        return node_error_response(
            StatusCode::NOT_IMPLEMENTED,
            "upgrade_unsupported",
            "protocol upgrades (WebSocket) are not supported over /c/",
            None,
            false,
            &ctx,
        );
    }

    // 5. Parse `/c/<id>/p/<pass>/<rest>` or `/c/<id>/a/<rest>` (§8.3).
    let Some(parsed_path) = parse_c_path(&raw_path) else {
        return sealed_404(&headers, Some(shell_origin));
    };
    let (comp_id, subpath, is_browser, raw_pass_opt) = match parsed_path {
        ParsedCPath::Browser { id, pass, subpath } => (
            id.to_owned(),
            subpath.to_owned(),
            true,
            Some(pass.to_owned()),
        ),
        ParsedCPath::Client { id, subpath } => (id.to_owned(), subpath.to_owned(), false, None),
    };

    // 6. Strict raw path validation (path ONLY — query passes byte-for-byte untouched, §8.3).
    if let Err(why) = validate_raw_subpath(&subpath) {
        return node_error_response(
            StatusCode::BAD_REQUEST,
            "bad_path",
            why,
            None,
            is_iframe_doc_request(&headers),
            &ctx,
        );
    }

    // 7. Lookup enabled companion entry & check `blocked_paths`, `allow_relay`, and licence (§8.2, §8.3).
    let cfg = src.config.load_full();
    let Some(entry) = cfg
        .companion
        .iter()
        .find(|c| c.id.as_str() == comp_id && c.enabled && !c.link)
        .cloned()
    else {
        return sealed_404(&headers, Some(shell_origin));
    };
    let upstream_path = format!("/{subpath}");
    if is_blocked_path(&upstream_path, &entry.blocked_paths) {
        return sealed_404(&headers, Some(shell_origin));
    }
    if relayed && !entry.allow_relay {
        return node_error_response(
            StatusCode::FORBIDDEN,
            "companion_not_relayed",
            "this companion is not enabled through WrenDNS Cloud",
            None,
            is_iframe_doc_request(&headers),
            &ctx,
        );
    }
    let now = now_secs();
    if let Some(product) = &entry.product {
        let (status, _) =
            crate::companion_keys::evaluate_product_entitlement(&src, product.as_str(), now);
        if !status.permits_access() {
            let p = crate::companion_keys::entitlement_refusal_problem(
                &comp_id,
                product.as_str(),
                &status,
            );
            let code_str = status.error_code().unwrap_or("companion_not_licensed");
            return node_error_response(
                StatusCode::FORBIDDEN,
                code_str,
                &p.detail,
                None,
                is_iframe_doc_request(&headers),
                &ctx,
            );
        }
    }

    // 8. `OPTIONS` preflight answered directly by the node — NEVER forwarded and NOT counted
    // against concurrency limits (§8.4, §8.7).
    if method == Method::OPTIONS {
        let mut allow_headers = vec![
            "Content-Type".to_owned(),
            "Accept".to_owned(),
            "Last-Event-ID".to_owned(),
        ];
        for h in &entry.request_headers {
            allow_headers.push(h.as_str().to_owned());
        }
        let mut resp = StatusCode::NO_CONTENT.into_response();
        resp.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"),
        );
        if let Ok(hv) = HeaderValue::from_str(&allow_headers.join(", ")) {
            resp.headers_mut()
                .insert(header::ACCESS_CONTROL_ALLOW_HEADERS, hv);
        }
        resp.headers_mut().insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("600"),
        );
        ctx.is_node_generated = true;
        return seal(resp, &ctx);
    }

    let client_ip = remote(&auth, req.extensions(), &headers);
    let current_tenant = crate::companion_keys::tenant_for_companion(&src, &entry);
    let prefix = match &raw_pass_opt {
        Some(p) => format!("/c/{comp_id}/p/{p}/"),
        None => format!("/c/{comp_id}/a/"),
    };
    ctx.prefix = Some(prefix.clone());
    ctx.upstream_origin = entry.upstream_origin();

    let htu = match &raw_query {
        Some(q) if !q.is_empty() => format!("{upstream_path}?{q}"),
        _ => upstream_path.clone(),
    };

    // 9. Authenticate browser pass OR API-client Bearer token (§8.3, §8.12).
    let (pass_id_opt, theme_opt, seed) = if is_browser {
        let raw_pass = raw_pass_opt.as_deref().unwrap_or("");
        if !https && !loopback {
            return node_error_response(
                StatusCode::FORBIDDEN,
                "companion_needs_https",
                "companion pass-through requires HTTPS or direct loopback",
                None,
                is_iframe_doc_request(&headers),
                &ctx,
            );
        }
        let sfs = headers
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_ascii_lowercase());
        let sfd = headers
            .get("sec-fetch-dest")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_ascii_lowercase());

        // Top-level pass URL opened in a browser tab (`Sec-Fetch-Dest: document`):
        // end the pass immediately and return a sealed 303 to `/#/c/<id>/<path>?<query>` (§8.3).
        if sfd.as_deref() == Some("document") {
            src.companions.proxy.passes.revoke_token(raw_pass);
            let target = match &raw_query {
                Some(q) if !q.is_empty() => format!("/#/c/{comp_id}/{subpath}?{q}"),
                _ if subpath.is_empty() => format!("/#/c/{comp_id}"),
                _ => format!("/#/c/{comp_id}/{subpath}"),
            };
            let mut resp = StatusCode::SEE_OTHER.into_response();
            if let Ok(hv) = HeaderValue::from_str(&target) {
                resp.headers_mut().insert(header::LOCATION, hv);
            }
            ctx.is_node_generated = true;
            return seal(resp, &ctx);
        }

        // Fetch Metadata checks on browser path (§8.3).
        let Some(site) = sfs.as_deref() else {
            return node_error_response(
                StatusCode::FORBIDDEN,
                "cross_site_refused",
                "companion pass-through requires Sec-Fetch-Site",
                None,
                false,
                &ctx,
            );
        };
        let Some(dest) = sfd.as_deref() else {
            return node_error_response(
                StatusCode::FORBIDDEN,
                "cross_site_refused",
                "companion pass-through requires Sec-Fetch-Dest",
                None,
                false,
                &ctx,
            );
        };
        if !ALLOWED_FETCH_DESTS.contains(&dest) {
            return node_error_response(
                StatusCode::FORBIDDEN,
                "cross_site_refused",
                "disallowed Sec-Fetch-Dest for companion pass-through",
                None,
                false,
                &ctx,
            );
        }
        if site == "same-origin" && dest != "iframe" {
            return node_error_response(
                StatusCode::FORBIDDEN,
                "cross_site_refused",
                "same-origin requests to /c/ are only allowed for iframe loads",
                None,
                false,
                &ctx,
            );
        }

        let active = match src.companions.proxy.passes.verify_and_touch(
            raw_pass,
            &comp_id,
            relayed,
            current_tenant.as_deref(),
            now,
        ) {
            Ok(a) => a,
            Err(PassLookupError::OtherNode) => {
                return node_error_response(
                    StatusCode::UNAUTHORIZED,
                    "pass_other_node",
                    "this pass belongs to another WrenDNS cluster member",
                    None,
                    is_iframe_doc_request(&headers),
                    &ctx,
                );
            }
            Err(PassLookupError::Expired) => {
                return node_error_response(
                    StatusCode::UNAUTHORIZED,
                    "pass_expired",
                    "companion pass is expired or invalid",
                    None,
                    is_iframe_doc_request(&headers),
                    &ctx,
                );
            }
        };

        // Session address binding (§8.3: any of up to 4 normalized addresses seen for this session
        // in the last hour; IPv6 normalized to /64).
        if !auth.session_ip_allowed(&active.session_hash, client_ip, now) {
            return node_error_response(
                StatusCode::UNAUTHORIZED,
                "pass_expired",
                "client address is not bound to this companion pass's session",
                None,
                is_iframe_doc_request(&headers),
                &ctx,
            );
        }

        // Verify the backing session is still alive and read fresh step-up `auth_time`/`amr`.
        let auth_snap = Arc::clone(&auth);
        let sh = active.session_hash.clone();
        let live_snap =
            tokio::task::spawn_blocking(move || auth_snap.session_snapshot_by_hash(&sh, now))
                .await
                .ok()
                .and_then(Result::ok)
                .flatten();
        let Some(snap) = live_snap else {
            src.companions
                .proxy
                .passes
                .revoke_for_session(&active.session_hash);
            return node_error_response(
                StatusCode::UNAUTHORIZED,
                "pass_expired",
                "backing node session has ended",
                None,
                is_iframe_doc_request(&headers),
                &ctx,
            );
        };
        let min_role = match entry.min_role.as_str() {
            "admin" => Role::Admin,
            "operator" => Role::Operator,
            _ => Role::Viewer,
        };
        let Some(eff_role) = snap.companion_role else {
            return node_error_response(
                StatusCode::FORBIDDEN,
                "below_min_role",
                "custom role does not satisfy companion min_role",
                None,
                is_iframe_doc_request(&headers),
                &ctx,
            );
        };
        if eff_role < min_role {
            return node_error_response(
                StatusCode::FORBIDDEN,
                "below_min_role",
                "user role is below companion min_role",
                None,
                is_iframe_doc_request(&headers),
                &ctx,
            );
        }

        let release_name = entry.claims.iter().any(|c| c.as_str() == "name");
        let release_email = entry.claims.iter().any(|c| c.as_str() == "email");
        let release_addr = entry.claims.iter().any(|c| c.as_str() == "address");
        let email = if release_email && snap.username.contains('@') {
            Some(snap.username.clone())
        } else {
            None
        };
        let seed = AssertionSeed {
            companion_id: comp_id.clone(),
            via: if relayed { "relay" } else { "lan" },
            kind: "user",
            tenant: current_tenant,
            sub: format!("user:{}", snap.user_id),
            name: release_name.then_some(snap.username),
            email,
            cip: release_addr.then(|| client_ip.to_canonical().to_string()),
            role: eff_role,
            perms: snap.perms,
            amr: Some(snap.amr),
            auth_time: Some(snap.created),
            session_hash: Some(active.session_hash),
            htm: method.as_str().to_owned(),
            htu: htu.clone(),
        };
        (Some(active.pass_id), Some(active.theme), seed)
    } else {
        // API-client path `/c/<id>/a/<path>` (§8.12).
        if headers.contains_key("sec-fetch-site") {
            return node_error_response(
                StatusCode::FORBIDDEN,
                "cross_site_refused",
                "browser requests are refused on the companion API-client path",
                None,
                false,
                &ctx,
            );
        }
        let bearer = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let Some(token_str) = bearer else {
            return node_error_response(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "API-client path requires Authorization: Bearer <token>",
                None,
                false,
                &ctx,
            );
        };
        let auth_tok = Arc::clone(&auth);
        let cid = comp_id.clone();
        let verified = tokio::task::spawn_blocking(move || {
            auth_tok.authenticate_companion_client_token(&cid, &token_str, client_ip, now)
        })
        .await;
        let client_auth = match verified {
            Ok(Ok(ca)) => ca,
            Ok(Err(p)) => {
                let code_str = match p.code {
                    wrendns_api::problem::Code::RateLimited => "rate_limited",
                    wrendns_api::problem::Code::Forbidden => "forbidden",
                    _ => "unauthorized",
                };
                return node_error_response(
                    p.code_status(),
                    code_str,
                    &p.detail,
                    p.retry_after,
                    false,
                    &ctx,
                );
            }
            Err(_) => {
                return node_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "token verification failed",
                    None,
                    false,
                    &ctx,
                );
            }
        };
        let min_role = match entry.min_role.as_str() {
            "admin" => Role::Admin,
            "operator" => Role::Operator,
            _ => Role::Viewer,
        };
        if client_auth.role < min_role {
            return node_error_response(
                StatusCode::FORBIDDEN,
                "below_min_role",
                "token role is below companion min_role",
                None,
                false,
                &ctx,
            );
        }
        let release_name = entry.claims.iter().any(|c| c.as_str() == "name");
        let release_addr = entry.claims.iter().any(|c| c.as_str() == "address");
        let seed = AssertionSeed {
            companion_id: comp_id.clone(),
            via: if relayed { "relay" } else { "lan" },
            kind: "client",
            tenant: current_tenant,
            sub: client_auth.sub,
            name: release_name.then_some(client_auth.owner_name),
            email: None,
            cip: release_addr.then(|| client_ip.to_canonical().to_string()),
            role: client_auth.role,
            perms: Vec::new(),
            amr: None,
            auth_time: None,
            session_hash: None,
            htm: method.as_str().to_owned(),
            htu: htu.clone(),
        };
        (None, None, seed)
    };

    // 10. Reject declared request bodies > 8 MiB before acquiring upstream resources (§8.7).
    if let Some(cl) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<usize>().ok())
        && cl > MAX_REQ_BODY_BYTES
    {
        return node_error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "body_too_large",
            "request body exceeds 8 MiB limit",
            None,
            false,
            &ctx,
        );
    }

    // 11. Concurrency gates (per-pass 6 [2s], relay 12 [2s], per-companion 24 & per-node 32 + 64 queue [5s], §8.7).
    let Ok(permits) = acquire_permits(&src.companions.proxy, pass_id_opt, &comp_id, relayed).await
    else {
        src.companions
            .proxy
            .proxied_errors
            .fetch_add(1, Ordering::Relaxed);
        return node_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "companion_busy",
            "companion proxy concurrency limit reached",
            Some(1),
            is_iframe_doc_request(&headers),
            &ctx,
        );
    };

    src.companions
        .proxy
        .proxied_total
        .fetch_add(1, Ordering::Relaxed);

    // 12. Filter incoming request headers to the exact allow-list + entry's `request_headers` (§8.4).
    let mut fwd_headers = HeaderMap::new();
    let base_allow = if is_browser {
        ALLOWED_BROWSER_REQUEST_HEADERS
    } else {
        ALLOWED_CLIENT_REQUEST_HEADERS
    };
    for (name, val) in &headers {
        let lower = name.as_str();
        let allowed = base_allow.contains(&lower)
            || entry
                .request_headers
                .iter()
                .any(|eh| eh.as_str().eq_ignore_ascii_case(lower));
        if allowed {
            fwd_headers.append(name.clone(), val.clone());
        }
    }

    // 13. Bounded 4×16 KiB streaming channels between `wrendns-rt` and `wrendns-companion` (§8.7).
    let (req_body_tx, req_body_rx) = mpsc::channel::<Result<Bytes, io::Error>>(BODY_CHANNEL_SLOTS);
    let (head_tx, head_rx) = oneshot::channel::<
        Result<
            (
                StatusCode,
                HeaderMap,
                mpsc::Receiver<Result<Bytes, io::Error>>,
                Option<SsePermits>,
            ),
            (&'static str, StatusCode, String),
        >,
    >();

    // Pump incoming request body into `req_body_tx` on `wrendns-rt` with 8 MiB hard cap,
    // 30 s inter-chunk timeout, and 8 MiB/s token bucket.
    let mut incoming_body = req.into_body();
    let proxy_for_in = Arc::clone(&src.companions.proxy);
    let cid_for_in = comp_id.clone();
    tokio::spawn(async move {
        let mut total = 0usize;
        while let Ok(frame_opt) =
            tokio::time::timeout(CHUNK_IDLE_TIMEOUT, incoming_body.frame()).await
        {
            let Some(frame_res) = frame_opt else {
                break;
            };
            match frame_res {
                Ok(frame) => {
                    if let Ok(mut data) = frame.into_data() {
                        if data.is_empty() {
                            continue;
                        }
                        total = total.saturating_add(data.len());
                        if total > MAX_REQ_BODY_BYTES {
                            let _ = req_body_tx
                                .send(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "request body exceeded 8 MiB limit",
                                )))
                                .await;
                            return;
                        }
                        while !data.is_empty() {
                            let take = data.len().min(CHUNK_CAP_BYTES);
                            let chunk = data.split_to(take);
                            let delay =
                                proxy_for_in.throttle_delay(false, &cid_for_in, chunk.len());
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            if req_body_tx.send(Ok(chunk)).await.is_err() {
                                return;
                            }
                        }
                    }
                }
                Err(e) => {
                    let _ = req_body_tx
                        .send(Err(io::Error::other(format!(
                            "request body read failed: {e}"
                        ))))
                        .await;
                    return;
                }
            }
        }
    });

    // Dispatch ALL upstream network I/O, TLS, and Ed25519 assertion signing onto the dedicated
    // nice-10 `wrendns-companion` thread (§8.7).
    let src_for_worker = Arc::clone(&src);
    let member_ips = member_ips_of(&src);
    let shell_origin_for_worker = shell_origin.clone();
    let prefix_for_worker = prefix.clone();
    let embed_val = if is_browser { "frame" } else { "client" };
    let worker_fut = async move {
        run_upstream_exchange(
            src_for_worker,
            entry,
            member_ips,
            method,
            htu,
            fwd_headers,
            req_body_rx,
            seed,
            prefix_for_worker,
            embed_val,
            theme_opt,
            shell_origin_for_worker,
            pass_id_opt,
            head_tx,
        )
        .await;
    };
    if !src.companions.spawn_on_worker(Box::pin(worker_fut)) {
        src.companions
            .proxy
            .proxied_errors
            .fetch_add(1, Ordering::Relaxed);
        return node_error_response(
            StatusCode::BAD_GATEWAY,
            "companion_unreachable",
            "companion worker is not running",
            None,
            is_iframe_doc_request(&headers),
            &ctx,
        );
    }

    match head_rx.await {
        Ok(Ok((status, resp_headers, resp_rx, sse_permits))) => {
            let body = Body::new(ChannelBody {
                rx: resp_rx,
                _permits: Some(permits),
                _sse: sse_permits,
            });
            let mut resp = Response::new(body);
            *resp.status_mut() = status;
            *resp.headers_mut() = resp_headers;
            seal(resp, &ctx)
        }
        Ok(Err((code, status, msg))) => {
            src.companions
                .proxy
                .proxied_errors
                .fetch_add(1, Ordering::Relaxed);
            let retry_after = (code == "companion_busy").then_some(1);
            node_error_response(
                status,
                code,
                &msg,
                retry_after,
                is_iframe_doc_request(&headers),
                &ctx,
            )
        }
        Err(_) => {
            src.companions
                .proxy
                .proxied_errors
                .fetch_add(1, Ordering::Relaxed);
            node_error_response(
                StatusCode::BAD_GATEWAY,
                "companion_unreachable",
                "companion upstream exchange aborted",
                None,
                is_iframe_doc_request(&headers),
                &ctx,
            )
        }
    }
}

async fn acquire_permits(
    proxy: &ProxyState,
    pass_id: Option<u64>,
    companion_id: &str,
    relayed: bool,
) -> Result<ProxyPermits, ()> {
    // 1. Per-pass limit (6 in flight, 2 s wait, §8.7).
    let pass_permit = if let Some(pid) = pass_id {
        let sem = proxy.pass_semaphore(pid);
        let p = tokio::time::timeout(PASS_WAIT_TIMEOUT, sem.acquire_owned())
            .await
            .ok()
            .and_then(Result::ok)
            .ok_or(())?;
        Some(p)
    } else {
        None
    };

    // 2. Relay limit (12 of 32 UI streams, 2 s wait, §8.7).
    let relay_permit = if relayed {
        let p = tokio::time::timeout(
            PASS_WAIT_TIMEOUT,
            Arc::clone(&proxy.relay_in_flight).acquire_owned(),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or(())?;
        Some(p)
    } else {
        None
    };

    // 3. Node queue cap (at most 64 waiting, §8.7).
    let prev = proxy.node_queue.fetch_add(1, Ordering::AcqRel);
    let _qguard = QueueGuard(Arc::clone(&proxy.node_queue));
    if prev >= MAX_NODE_QUEUE {
        return Err(());
    }

    // 4. Per-companion (24) and per-node (32) permits (5 s wait, §8.7).
    let deadline = tokio::time::Instant::now() + NODE_WAIT_TIMEOUT;
    let comp_sem = proxy.companion_semaphore(companion_id);
    let comp_permit = tokio::time::timeout_at(deadline, comp_sem.acquire_owned())
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or(())?;
    let node_permit =
        tokio::time::timeout_at(deadline, Arc::clone(&proxy.node_in_flight).acquire_owned())
            .await
            .ok()
            .and_then(Result::ok)
            .ok_or(())?;

    Ok(ProxyPermits {
        _pass: pass_permit,
        _relay: relay_permit,
        _companion: comp_permit,
        _node: node_permit,
    })
}

/// Runs entirely on the dedicated nice-10 `wrendns-companion` thread:
/// re-resolves upstream IP + checks address class, connects TCP/TLS with pin verification,
/// signs `WrenDNS-Assertion` immediately before writing, streams request/response bodies with
/// strict caps and cut-as-error truncation handling.
type UpstreamHeadResult = Result<
    (
        StatusCode,
        HeaderMap,
        mpsc::Receiver<Result<Bytes, io::Error>>,
        Option<SsePermits>,
    ),
    (&'static str, StatusCode, String),
>;

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_upstream_exchange(
    src: Arc<Sources>,
    entry: CompanionConfig,
    member_ips: Vec<IpAddr>,
    method: Method,
    htu: String,
    mut fwd_headers: HeaderMap,
    req_body_rx: mpsc::Receiver<Result<Bytes, io::Error>>,
    seed: AssertionSeed,
    prefix: String,
    embed_val: &'static str,
    theme_opt: Option<String>,
    shell_origin: String,
    pass_id_opt: Option<u64>,
    head_tx: oneshot::Sender<UpstreamHeadResult>,
) {
    let Ok(parsed) = parse_upstream(entry.upstream.as_str()) else {
        let _ = head_tx.send(Err((
            "companion_unreachable",
            StatusCode::BAD_GATEWAY,
            "invalid companion upstream URL".to_owned(),
        )));
        return;
    };

    // Re-resolve upstream name and verify address class at EVERY connect (§8.7).
    #[cfg(test)]
    let test_override = src
        .companions
        .proxy
        .test_upstreams
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(entry.id.as_str())
        .copied();
    #[cfg(not(test))]
    let test_override: Option<SocketAddr> = None;

    let target_sock = if let Some(sa) = test_override {
        sa
    } else {
        let ips = match resolve_target_ips(&parsed, &entry.address, &member_ips).await {
            Ok(ips) => ips,
            Err(p) => {
                let _ = head_tx.send(Err((
                    "companion_unreachable",
                    StatusCode::BAD_GATEWAY,
                    p.detail,
                )));
                return;
            }
        };
        let Some(&ip) = ips.first() else {
            let _ = head_tx.send(Err((
                "companion_unreachable",
                StatusCode::BAD_GATEWAY,
                "companion resolved to no allowed addresses".to_owned(),
            )));
            return;
        };
        SocketAddr::new(ip, parsed.port)
    };

    // Connect TCP (+ TLS with pin verification) within 2 s (§8.7).
    let tcp = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(target_sock)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            let _ = head_tx.send(Err((
                "companion_unreachable",
                StatusCode::BAD_GATEWAY,
                format!("cannot connect to companion: {e}"),
            )));
            return;
        }
        Err(_) => {
            let _ = head_tx.send(Err((
                "companion_unreachable",
                StatusCode::BAD_GATEWAY,
                "timed out connecting to companion".to_owned(),
            )));
            return;
        }
    };

    let (mut sender, conn_task): (
        hyper::client::conn::http1::SendRequest<ChannelBody>,
        tokio::task::JoinHandle<()>,
    ) = if parsed.https {
        let verifier = match PinnedVerifier::new(&entry.tls_pin) {
            Ok(v) => v,
            Err(e) => {
                let _ = head_tx.send(Err((
                    "companion_unreachable",
                    StatusCode::BAD_GATEWAY,
                    format!("companion TLS pin setup failed: {e}"),
                )));
                return;
            }
        };
        let provider = Arc::clone(&verifier.provider);
        let Ok(builder) = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
        else {
            let _ = head_tx.send(Err((
                "companion_unreachable",
                StatusCode::BAD_GATEWAY,
                "companion TLS client config failed".to_owned(),
            )));
            return;
        };
        let mut tls_cfg = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let Ok(sn) = rustls::pki_types::ServerName::try_from(parsed.host.clone()) else {
            let _ = head_tx.send(Err((
                "companion_unreachable",
                StatusCode::BAD_GATEWAY,
                "invalid companion TLS server name".to_owned(),
            )));
            return;
        };
        let tls_stream = match tokio::time::timeout(
            CONNECT_TIMEOUT,
            TlsConnector::from(Arc::new(tls_cfg)).connect(sn, tcp),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                let _ = head_tx.send(Err((
                    "companion_unreachable",
                    StatusCode::BAD_GATEWAY,
                    format!("companion TLS handshake failed: {e}"),
                )));
                return;
            }
            Err(_) => {
                let _ = head_tx.send(Err((
                    "companion_unreachable",
                    StatusCode::BAD_GATEWAY,
                    "companion TLS handshake timed out".to_owned(),
                )));
                return;
            }
        };
        let Ok((s, conn)) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(UPSTREAM_READ_BUF_CAP)
            .handshake(TokioIo::new(tls_stream))
            .await
        else {
            let _ = head_tx.send(Err((
                "companion_unreachable",
                StatusCode::BAD_GATEWAY,
                "companion HTTP/1.1 handshake failed".to_owned(),
            )));
            return;
        };
        let handle = tokio::spawn(async move {
            let _ = conn.await;
        });
        (s, handle)
    } else {
        let Ok((s, conn)) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(UPSTREAM_READ_BUF_CAP)
            .handshake(TokioIo::new(tcp))
            .await
        else {
            let _ = head_tx.send(Err((
                "companion_unreachable",
                StatusCode::BAD_GATEWAY,
                "companion HTTP/1.1 handshake failed".to_owned(),
            )));
            return;
        };
        let handle = tokio::spawn(async move {
            let _ = conn.await;
        });
        (s, handle)
    };

    // Sign `WrenDNS-Assertion` RIGHT BEFORE writing the request upstream (after queue wait and
    // connect, with a fresh `jti` and `iat`, §8.5).
    let assertion = match build_and_sign_assertion(&src, seed) {
        Ok(tok) => tok,
        Err(p) => {
            conn_task.abort();
            let code = if p.code == wrendns_api::problem::Code::SecretsLocked {
                "secrets_locked"
            } else {
                "companion_unreachable"
            };
            let _ = head_tx.send(Err((code, p.code_status(), p.detail)));
            return;
        }
    };
    let req_id = random_id_22().unwrap_or_else(|_| "0000000000000000000000".to_owned());

    // Set upstream `Host` and the 7 `WrenDNS-*` contract headers (§8.4).
    let host_hdr = host_header_for(&parsed);
    if let Ok(hv) = HeaderValue::from_str(&host_hdr) {
        fwd_headers.insert(header::HOST, hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&assertion) {
        fwd_headers.insert(HeaderName::from_static("wrendns-assertion"), hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&prefix) {
        fwd_headers.insert(HeaderName::from_static("wrendns-prefix"), hv);
    }
    fwd_headers.insert(
        HeaderName::from_static("wrendns-embed"),
        HeaderValue::from_static(embed_val),
    );
    if let Some(theme) = theme_opt
        && let Ok(hv) = HeaderValue::from_str(&theme)
    {
        fwd_headers.insert(HeaderName::from_static("wrendns-theme"), hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&shell_origin) {
        fwd_headers.insert(HeaderName::from_static("wrendns-origin"), hv);
    }
    fwd_headers.insert(
        HeaderName::from_static("wrendns-contract"),
        HeaderValue::from_static("1"),
    );
    if let Ok(hv) = HeaderValue::from_str(&req_id) {
        fwd_headers.insert(HeaderName::from_static("wrendns-request-id"), hv);
    }

    let Ok(uri) = Uri::try_from(htu.as_str()) else {
        conn_task.abort();
        let _ = head_tx.send(Err((
            "bad_path",
            StatusCode::BAD_REQUEST,
            "invalid upstream request target".to_owned(),
        )));
        return;
    };
    let mut up_req = Request::new(ChannelBody {
        rx: req_body_rx,
        _permits: None,
        _sse: None,
    });
    *up_req.method_mut() = method.clone();
    *up_req.uri_mut() = uri;
    *up_req.headers_mut() = fwd_headers;

    let header_timeout = Duration::from_secs(u64::from(entry.header_timeout_s.clamp(5, 120)));
    let up_resp = match tokio::time::timeout(header_timeout, sender.send_request(up_req)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            conn_task.abort();
            let _ = head_tx.send(Err((
                "companion_unreachable",
                StatusCode::BAD_GATEWAY,
                format!("companion upstream request failed: {e}"),
            )));
            return;
        }
        Err(_) => {
            conn_task.abort();
            let _ = head_tx.send(Err((
                "companion_timeout",
                StatusCode::GATEWAY_TIMEOUT,
                format!(
                    "companion did not return headers within {} s",
                    entry.header_timeout_s
                ),
            )));
            return;
        }
    };

    let status = up_resp.status();
    let resp_headers = up_resp.headers().clone();

    // Enforce 32 KiB upstream response header cap (§8.7).
    if request_header_bytes(&resp_headers) > MAX_RESP_HEADER_BYTES {
        conn_task.abort();
        let _ = head_tx.send(Err((
            "companion_unreachable",
            StatusCode::BAD_GATEWAY,
            "companion response headers exceeded 32 KiB limit".to_owned(),
        )));
        return;
    }

    let is_sse = resp_headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().starts_with("text/event-stream"));

    let declared_len = resp_headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());

    if !is_sse && declared_len.is_some_and(|len| len > MAX_RESP_BODY_BYTES) {
        conn_task.abort();
        let _ = head_tx.send(Err((
            "companion_unreachable",
            StatusCode::BAD_GATEWAY,
            "companion response body exceeds 128 MiB limit".to_owned(),
        )));
        return;
    }

    let sse_permits = if is_sse {
        let pass_sse = if let Some(pid) = pass_id_opt {
            if let Ok(p) = src
                .companions
                .proxy
                .sse_pass_semaphore(pid)
                .try_acquire_owned()
            {
                Some(p)
            } else {
                conn_task.abort();
                let _ = head_tx.send(Err((
                    "companion_busy",
                    StatusCode::SERVICE_UNAVAILABLE,
                    "at most one SSE stream per pass".to_owned(),
                )));
                return;
            }
        } else {
            None
        };
        let Ok(node_sse) = Arc::clone(&src.companions.proxy.sse_node).try_acquire_owned() else {
            conn_task.abort();
            let _ = head_tx.send(Err((
                "companion_busy",
                StatusCode::SERVICE_UNAVAILABLE,
                "at most 8 SSE streams per node".to_owned(),
            )));
            return;
        };
        Some(SsePermits {
            _pass: pass_sse,
            _node: node_sse,
        })
    } else {
        None
    };

    let (resp_tx, resp_rx) = mpsc::channel::<Result<Bytes, io::Error>>(BODY_CHANNEL_SLOTS);
    if head_tx
        .send(Ok((status, resp_headers, resp_rx, sse_permits)))
        .is_err()
    {
        conn_task.abort();
        return;
    }

    // Stream response body chunks with strict cap, idle timeout, exchange deadline, and
    // cut-as-error propagation (§8.7).
    let mut body = up_resp.into_body();
    let started = Instant::now();
    let idle_limit = if is_sse {
        SSE_IDLE_TIMEOUT
    } else {
        CHUNK_IDLE_TIMEOUT
    };
    let mut sent_bytes: u64 = 0;
    let cid = entry.id.to_string();

    loop {
        if !is_sse && started.elapsed() > EXCHANGE_MAX_DURATION {
            let _ = resp_tx
                .send(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "companion response exceeded 15-minute exchange limit",
                )))
                .await;
            conn_task.abort();
            return;
        }
        let next = tokio::time::timeout(idle_limit, body.frame()).await;
        match next {
            Err(_) => {
                let _ = resp_tx
                    .send(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "companion response body stalled",
                    )))
                    .await;
                conn_task.abort();
                return;
            }
            Ok(None) => {
                // Verify declared Content-Length was actually reached (except HEAD / 204 / 304).
                if method != Method::HEAD
                    && status != StatusCode::NO_CONTENT
                    && status != StatusCode::NOT_MODIFIED
                    && !status.is_redirection()
                    && let Some(expected) = declared_len
                    && sent_bytes < expected
                {
                    let _ = resp_tx
                        .send(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "companion closed response before declared Content-Length",
                        )))
                        .await;
                }
                return;
            }
            Ok(Some(Err(e))) => {
                let _ = resp_tx
                    .send(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("companion response stream error: {e}"),
                    )))
                    .await;
                conn_task.abort();
                return;
            }
            Ok(Some(Ok(frame))) => {
                // Trailers are dropped (§8.6); forward data frames only.
                if let Ok(mut data) = frame.into_data() {
                    if data.is_empty() {
                        continue;
                    }
                    while !data.is_empty() {
                        let take = data.len().min(CHUNK_CAP_BYTES);
                        let chunk = data.split_to(take);
                        sent_bytes = sent_bytes.saturating_add(chunk.len() as u64);
                        if !is_sse && sent_bytes > MAX_RESP_BODY_BYTES {
                            let _ = resp_tx
                                .send(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "companion response exceeded 128 MiB limit",
                                )))
                                .await;
                            conn_task.abort();
                            return;
                        }
                        let delay = src.companions.proxy.throttle_delay(true, &cid, chunk.len());
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        if resp_tx.send(Ok(chunk)).await.is_err() {
                            conn_task.abort();
                            return;
                        }
                    }
                }
            }
        }
    }
}

fn build_and_sign_assertion(
    src: &Sources,
    seed: AssertionSeed,
) -> Result<String, wrendns_api::problem::Problem> {
    let state =
        src.auth.get().map(|a| a.state().clone()).ok_or_else(|| {
            wrendns_api::problem::Problem::unavailable("state store is not ready")
        })?;
    let registry_id = ensure_registry_id(src)?;
    let node = node_name_of(src);
    let now = now_secs();
    let jti = random_id_22()?;
    let sid = seed
        .session_hash
        .as_deref()
        .map(|sh| companion_sid(&registry_id, &seed.companion_id, sh));
    let claims = AssertionClaims {
        iss: format!("wrendns:reg:{registry_id}"),
        aud: format!("wrendns-companion:{}", seed.companion_id),
        node,
        via: seed.via.to_owned(),
        kind: seed.kind.to_owned(),
        tenant: seed.tenant,
        sub: seed.sub,
        name: seed.name,
        email: seed.email,
        cip: seed.cip,
        role: seed.role.as_str().to_owned(),
        perms: seed.perms,
        amr: seed.amr,
        auth_time: seed.auth_time,
        sid,
        htm: seed.htm,
        htu: seed.htu,
        iat: now,
        exp: now.saturating_add(ASSERTION_TTL_SECS),
        jti,
    };
    src.companions
        .keys
        .sign_compact_assertion(&state, &src.secrets, &claims, now)
}
