//! Authentication endpoints and middleware (REQ: API-003).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::Router;
use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{delete, get, patch, post};
use base64::Engine;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use wrendns_store::state::User;

use super::{Actor, Auth, NewSession, Presented, Principal, Role, Scope, Via, crypto};
use crate::problem::{Code, Problem};

/// Header carrying the caller's reason for a change, stored in the audit log (AGT-005).
pub const REASON: &str = "x-wrendns-reason";

pub(crate) fn reason(headers: &HeaderMap) -> Option<String> {
    headers
        .get(REASON)
        .or_else(|| headers.get(crate::legacy::REASON))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .map(|r| r.chars().take(500).collect())
}

/// The session cookie's name on plain HTTP (and legacy fallback).
pub const COOKIE: &str = "wrendns_session";
/// REQ: API-004, API-906, CLD-902 (T36.6, T31.20, ADR-1049 §4, ADR-1121 point 7) — host-only
/// session cookie emitted over HTTPS (`Secure`, `Path=/`, no `Domain`). A sibling host under the
/// same home domain cannot plant or shadow it.
pub const HOST_COOKIE: &str = "__Host-wrendns_session";
/// REQ: API-004, CLD-902 (T36.6, ADR-1049 §4) — `__Host-` prefixed OIDC state cookie emitted over HTTPS.
pub const HOST_FLOW_COOKIE: &str = "__Host-wrendns_oidc";
/// REQ: API-004, CLD-902 (T36.6, ADR-1049 §4) — `__Host-` prefixed hosted factor cookie emitted over HTTPS.
pub const HOST_FACTOR_COOKIE: &str = "__Host-wrendns_factor";
/// REQ: API-906 (T31.20, ADR-1121 point 7) — requests whose headers exceed 16 KiB get a 431 page
/// explaining how to clear site cookies (cookie-flood defence).
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
const ISSUER: &str = "WrenDNS";

type AuthState = Arc<Auth>;

/// REQ: AGT-005 — the client address of the request an in-process call is made for. The
/// MCP server puts it on the REST requests it builds (they have no peer address of their
/// own), so lockouts and the audit log see the agent's address, not `0.0.0.0`.
#[derive(Debug, Clone, Copy)]
pub struct OnBehalfOf(pub IpAddr);

pub(crate) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        // A clock before 1970 fails closed: every token then reads as expired.
        .map_or(u64::MAX, |d| d.as_secs())
}

pub(crate) async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, Problem> + Send + 'static,
) -> Result<T, Problem> {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|e| Err(Problem::internal(format!("request worker failed: {e}"))))
}

/// A JSON body, or a problem+json 400 (axum's default rejection is plain text).
pub(crate) fn body<T>(b: Result<Json<T>, JsonRejection>) -> Result<T, Problem> {
    b.map(|Json(v)| v)
        .map_err(|e| Problem::invalid(format!("request body: {}", e.body_text())))
}

/// The client's address. On a relayed request (`RelayContext`), always returns the broker's
/// reported address and never reads `X-Forwarded-For` or `ConnectInfo` (REQ: CLD-901, `spec/14`
/// §12.2). Behind a trusted proxy (`[api] trusted_proxies`: an ingress, a reverse proxy) it's the
/// rightmost `X-Forwarded-For` entry that isn't itself a trusted proxy; entries further left are
/// client-supplied and can be forged, and an entry that isn't a bare address stops the walk (the
/// client is then the peer). Used for lockouts, the per-client sign-in limit, break-glass networks, Stage 2 pass
/// binding, and audit entries.
pub fn remote(auth: &Auth, req_ext: &axum::http::Extensions, headers: &HeaderMap) -> IpAddr {
    if let Some(relay) = req_ext.get::<super::RelayContext>() {
        return relay.reported_ip;
    }
    if let Some(o) = req_ext.get::<OnBehalfOf>() {
        return o.0;
    }
    let peer = req_ext
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |c| c.0.ip());
    if !is_trusted_proxy(auth, peer) {
        return peer;
    }
    // REQ: API-004 (T56.3, ADR-1142) - a listed proxy whose forwarded client can't be read is one
    // shared client that is not on the LAN, not loopback and not the proxy: lockouts, the sign-in
    // limit, the audit log and the LAN checks all see [`UNUSABLE_FORWARDED_CLIENT`], never the
    // proxy's own (often loopback or LAN) address.
    match forwarded_walk(headers, |ip| is_trusted_proxy(auth, ip)) {
        Walk::Client(ip) => ip,
        Walk::Unusable => UNUSABLE_FORWARDED_CLIENT,
        Walk::Exhausted => peer,
    }
}

/// REQ: API-004 (T56.3, ADR-1142; upstream b826d811e) — the client address from the
/// `X-Forwarded-For` field lines, read from the right, per entry: an entry is trimmed of ASCII
/// whitespace only and must be a bare IPv4 or IPv6 address; an address that `trusted` calls a
/// proxy is walked past, and the first other address is the client. An entry that is not a bare
/// address (not text, empty, with a port or brackets, a zone id, a token) ends the walk with
/// `peer`, as with no header: the entries to its left are the client's own and are never read.
fn forwarded_client(headers: &HeaderMap, peer: IpAddr, trusted: impl Fn(IpAddr) -> bool) -> IpAddr {
    match forwarded_walk(headers, trusted) {
        Walk::Client(ip) => ip,
        Walk::Unusable | Walk::Exhausted => peer,
    }
}

/// How the `X-Forwarded-For` walk ended.
#[derive(Debug, PartialEq, Eq)]
enum Walk {
    /// The first address that is not a listed proxy.
    Client(IpAddr),
    /// An entry that is not a bare address ended the walk.
    Unusable,
    /// Every entry was a listed proxy, or there was no header.
    Exhausted,
}

fn forwarded_walk(headers: &HeaderMap, trusted: impl Fn(IpAddr) -> bool) -> Walk {
    for line in headers.get_all("x-forwarded-for").iter().rev() {
        for entry in line.as_bytes().rsplit(|b| *b == b',') {
            let ip = std::str::from_utf8(entry.trim_ascii())
                .ok()
                .and_then(|s| s.parse::<IpAddr>().ok());
            match ip {
                Some(ip) if trusted(ip) => {}
                Some(ip) => return Walk::Client(ip),
                None => return Walk::Unusable,
            }
        }
    }
    Walk::Exhausted
}

/// REQ: API-004 (T56.3, ADR-1142) — the peer is a listed proxy, but its `X-Forwarded-For` has an
/// entry that is not a bare address, so the client can't be told. The request is then treated as
/// proxied, not as the proxy's own address (often loopback): break-glass refuses it, and the
/// per-client sign-in limit counts it (under [`UNUSABLE_FORWARDED_CLIENT`]).
pub(crate) fn forwarded_unusable(
    auth: &Auth,
    req_ext: &axum::http::Extensions,
    headers: &HeaderMap,
) -> bool {
    if super::is_relayed(req_ext) || req_ext.get::<OnBehalfOf>().is_some() {
        return false;
    }
    let Some(peer) = req_ext.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip()) else {
        return false;
    };
    is_trusted_proxy(auth, peer)
        && forwarded_walk(headers, |ip| is_trusted_proxy(auth, ip)) == Walk::Unusable
}

/// The address the per-client sign-in limit counts a request under when a listed proxy sent an
/// unusable `X-Forwarded-For` ([`forwarded_unusable`]): from the discard-only range, so it is never
/// a real client and is not loopback.
pub(crate) const UNUSABLE_FORWARDED_CLIENT: IpAddr =
    IpAddr::V6(std::net::Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 1));

/// REQ: API-004 (T56.3, ADR-1142) — a request from a peer that is not a listed proxy, not loopback,
/// and carries proxy headers: a reverse proxy that is missing from `[api] trusted_proxies`. Every
/// person behind it looks like one client, so the per-client sign-in limit is shared by all of
/// them. `Some(peer)` then.
pub(crate) fn unlisted_proxy_peer(
    auth: &Auth,
    req_ext: &axum::http::Extensions,
    headers: &HeaderMap,
) -> Option<IpAddr> {
    if super::is_relayed(req_ext) || req_ext.get::<OnBehalfOf>().is_some() {
        return None;
    }
    let peer = req_ext.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip())?;
    let canonical = peer.to_canonical();
    (!canonical.is_loopback()
        && !canonical.is_unspecified()
        && !is_trusted_proxy(auth, peer)
        && ["x-forwarded-for", "forwarded", "x-real-ip"]
            .iter()
            .any(|h| headers.contains_key(*h)))
    .then_some(peer)
}

/// REQ: API-902 (ADR-956 §3) — [`remote`] under another proxy list: what the client address would
/// be if `proxies` were `[api] trusted_proxies`. The confirm route of a guarded `trusted-proxies`
/// change shows it, and nothing else reads it: break-glass networks, loopback-only checks, rate
/// limits and the audit source all keep the list in force.
pub(crate) fn remote_under(
    auth: &Auth,
    req_ext: &axum::http::Extensions,
    headers: &HeaderMap,
    proxies: &[(IpAddr, u8)],
) -> IpAddr {
    if let Some(relay) = req_ext.get::<super::RelayContext>() {
        return relay.reported_ip;
    }
    let trusted = |ip: IpAddr| proxies.iter().any(|(n, l)| super::in_network(ip, *n, *l));
    let _ = auth;
    let peer = req_ext
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |c| c.0.ip());
    if !trusted(peer) {
        return peer;
    }
    forwarded_client(headers, peer, trusted)
}

/// REQ: API-902 (ADR-956 §3, ADR-977 point 7 as amended 2026-11-27) — what a `proxy_list` proof
/// needs. The request passes in one of two ways. (1) Through the new list: its peer is one of the
/// new list's proxies and the client address under that list is a different address (else the
/// proxy's header was not read). (2) Directly: its peer is in neither the list in force (`old`) nor
/// the new one, so the change does not touch how this request is seen (an admin who reaches the node
/// directly can add or remove proxies, and a change that only removes entries can be confirmed). A
/// peer that is in the old list and not in the new one, or in the new list with no forwarded client,
/// proves nothing. `Some(client)` then (the peer itself in the direct case); `None` otherwise.
pub(crate) fn remote_under_proven(
    auth: &Auth,
    req_ext: &axum::http::Extensions,
    headers: &HeaderMap,
    new: &[(IpAddr, u8)],
    old: &[(IpAddr, u8)],
) -> Option<IpAddr> {
    if super::is_relayed(req_ext) {
        return None;
    }
    let peer = req_ext.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip())?;
    let listed = |l: &[(IpAddr, u8)]| l.iter().any(|(n, len)| super::in_network(peer, *n, *len));
    if listed(new) {
        let client = remote_under(auth, req_ext, headers, new);
        return (client != peer).then_some(client);
    }
    (!listed(old)).then_some(peer)
}

/// `ip` is one of `[api] trusted_proxies`.
fn is_trusted_proxy(auth: &Auth, ip: IpAddr) -> bool {
    auth.trusted_proxies()
        .iter()
        .any(|(n, l)| super::in_network(ip, *n, *l))
}

/// Headers a reverse proxy adds to a request (ADR-944).
const PROXY_HEADERS: [&str; 6] = [
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-real-ip",
    "forwarded",
];

/// True when this request must not sign in as break-glass (ADR-944, API-004): local sign-in is
/// off and the break-glass networks are the loopback default, and the request came through a
/// proxy that isn't trusted. Its address is then the proxy's (often loopback, on the same host),
/// so the client can't be told apart from the proxy. In-process MCP calls (`OnBehalfOf`) keep
/// the address they were made with.
pub(crate) fn break_glass_proxied(
    auth: &Auth,
    req_ext: &axum::http::Extensions,
    headers: &HeaderMap,
) -> bool {
    // REQ: CLD-901 (`spec/14` §12.2; T36.4 AC 3) — a relayed request is always remote: never
    // loopback, never inside `allowed_admin_networks`, never break-glass.
    if super::is_relayed(req_ext) {
        return true;
    }
    let s = auth.settings();
    if !(s.disable_local_login && s.break_glass_default) || req_ext.get::<OnBehalfOf>().is_some() {
        return false;
    }
    let peer = req_ext
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |c| c.0.ip());
    (!is_trusted_proxy(auth, peer) && PROXY_HEADERS.iter().any(|h| headers.contains_key(*h)))
        // REQ: API-004 (T56.3, ADR-1142) — a listed proxy whose forwarded client can't be read.
        || forwarded_unusable(auth, req_ext, headers)
}

/// REQ: API-004, API-016, CLD-902 (T36.6 AC 11, ADR-1049) — true only when the incoming HTTP
/// request arrived directly on the local network:
/// - NOT relayed (`!RelayContext` and `!ThroughTunnel`),
/// - NOT through a public listener (`!ListenerMeta.public`),
/// - NOT through a `proxy_protocol` listener (`!ListenerMeta.proxy_protocol`),
/// - NOT through an untrusted reverse proxy (`!break_glass_proxied`),
/// - on a request replayed for another node, by that node's own answer too (`Forwarded::lan`), and
/// - source address inside `allowed_admin_networks`.
#[must_use]
pub fn request_is_lan(auth: &Auth, req_ext: &axum::http::Extensions, headers: &HeaderMap) -> bool {
    if super::is_relayed(req_ext) {
        return false;
    }
    // REQ: CLU-003 — a request that another node took in: that node's own answer counts as well,
    // because only it saw the listener and the proxies in front of it.
    if req_ext
        .get::<super::identity_forward::Forwarded>()
        .is_some_and(|f| !f.lan)
    {
        return false;
    }
    if let Some(meta) = req_ext.get::<super::ListenerMeta>()
        && (meta.public || meta.proxy_protocol)
    {
        return false;
    }
    if break_glass_proxied(auth, req_ext, headers) {
        return false;
    }
    if req_ext.get::<ConnectInfo<SocketAddr>>().is_some() || req_ext.get::<OnBehalfOf>().is_some() {
        let ip = remote(auth, req_ext, headers);
        auth.in_allowed_admin_networks(ip)
    } else {
        !auth.settings().admin_networks.is_empty()
    }
}

/// REQ: API-004, API-016, CLD-902 (T36.6 AC 11, ADR-1049) — the single shared helper gating every
/// "on the LAN" step: true only when the current request arrived directly on the LAN AND the
/// session was created directly on the LAN (`origin == Lan && made_on_lan`).
///
/// A session opened through a `proxy_protocol` listener whose header claimed a LAN address is
/// NEVER a LAN session.
#[must_use]
pub fn session_made_on_lan(
    auth: &Auth,
    p: &Principal,
    req_ext: &axum::http::Extensions,
    headers: &HeaderMap,
) -> bool {
    if !request_is_lan(auth, req_ext, headers) {
        return false;
    }
    if !matches!(p.via, Via::Session { .. }) || p.agent.is_some() || p.display.is_some() {
        return false;
    }
    p.session
        .as_ref()
        .is_some_and(|s| s.origin == super::SessionOrigin::Lan && s.made_on_lan)
}

/// REQ: API-004, API-016, CLD-902 (T36.6 AC 11) — enforces an interactive LAN admin session
/// (never for agents, never over relay, never through public or `proxy_protocol` listeners).
pub(crate) fn require_lan_admin_session(
    auth: &Auth,
    p: &Principal,
    req_ext: &axum::http::Extensions,
    headers: &HeaderMap,
    what: &str,
) -> Result<(), Problem> {
    if p.agent.is_some() {
        return Err(Problem::new(
            Code::AgentNotAllowed,
            format!("{what} is not available to agents"),
        )
        .hint("Use an interactive administrator session on the local network."));
    }
    if p.is_custom_role || p.role != Role::Admin {
        return Err(Problem::new(
            Code::Forbidden,
            format!("this needs the admin role; you have {}", p.role_name),
        ));
    }
    if !matches!(p.via, Via::Session { .. }) {
        return Err(Problem::new(
            Code::Forbidden,
            format!("{what} requires a signed-in interactive administrator session"),
        )
        .hint("Sign in to the web UI on your local network."));
    }
    if super::is_relayed(req_ext) {
        return Err(Problem::new(
            Code::RemoteNotAllowed,
            format!("{what} can't be done through the remote connection"),
        )
        .hint("Sign in to the node's own web UI on your local network."));
    }
    if !session_made_on_lan(auth, p, req_ext, headers) {
        return Err(Problem::new(
            Code::LanSessionRequired,
            format!("{what} requires a session created directly on the local network"),
        )
        .hint("Sign in directly on a local listener from an address inside allowed_admin_networks (not relayed, not public, and not via proxy_protocol)."));
    }
    Ok(())
}

pub(crate) fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

/// REQ: API-003 (ADR-149) — set on every request that arrived over the API listener's own TLS
/// (`[api] tls`), by the listener; never from anything the client sends.
#[derive(Clone, Copy, Debug)]
pub struct TlsConnection;

/// REQ: API-003 (ADR-029, review 06-05) — the request came over HTTPS: the API listener's own
/// TLS (ADR-149), or a proxy in front said so with `X-Forwarded-Proto: https`. Like
/// `X-Forwarded-For`, the header is believed only from `[api] trusted_proxies` or loopback (a
/// TLS terminator on the same host), so a client talking plain HTTP can't claim HTTPS to send
/// HTTP Basic credentials in the clear. The MCP server's in-process requests carry it only when
/// their outer request qualified.
pub fn is_https(auth: &Auth, req_ext: &axum::http::Extensions, headers: &HeaderMap) -> bool {
    if req_ext.get::<TlsConnection>().is_some() || super::is_relayed(req_ext) {
        return true;
    }
    let says = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("https"));
    if !says || req_ext.get::<OnBehalfOf>().is_some() {
        return says;
    }
    req_ext.get::<ConnectInfo<SocketAddr>>().is_some_and(|c| {
        // `::ffff:127.0.0.1` (a `[::]` listener) is loopback too.
        let ip = c.0.ip().to_canonical();
        ip.is_loopback()
            || auth
                .trusted_proxies()
                .iter()
                .any(|(n, l)| super::in_network(ip, *n, *l))
    })
}

/// REQ: API-906 (T31.27, §8.10) — strict loopback check for Stage 2 passes on plain HTTP:
/// peer is loopback (never relayed), `remote()` equals peer (no trusted proxy), NO forwarding
/// headers (`X-Forwarded-For`, `X-Forwarded-Proto`, `Forwarded`), and `Host` host is `localhost`,
/// `127.0.0.1`, or `[::1]`.
pub fn is_strict_loopback(
    auth: &Auth,
    req_ext: &axum::http::Extensions,
    headers: &HeaderMap,
) -> bool {
    if super::is_relayed(req_ext) {
        return false;
    }
    let Some(peer) = req_ext
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_canonical())
    else {
        return false;
    };
    if !peer.is_loopback() {
        return false;
    }
    if remote(auth, req_ext, headers).to_canonical() != peer {
        return false;
    }
    if headers.contains_key("x-forwarded-for")
        || headers.contains_key("x-forwarded-proto")
        || headers.contains_key("forwarded")
    {
        return false;
    }
    let Some(host_raw) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let h = host_raw.trim();
    let host_only = if let Some(after) = h.strip_prefix('[') {
        after.split(']').next().unwrap_or("")
    } else {
        h.split(':').next().unwrap_or("")
    };
    host_only.eq_ignore_ascii_case("localhost") || host_only == "127.0.0.1" || host_only == "::1"
}

/// REQ: API-906 (T31.27, §8.10) — returns true if the request carries any proxy forwarding header
/// (`X-Forwarded-*` or `Forwarded`).
pub fn has_forwarding_headers(headers: &HeaderMap) -> bool {
    headers.contains_key("forwarded")
        || headers
            .keys()
            .any(|k| k.as_str().starts_with("x-forwarded-"))
}

/// REQ: API-906 (T31.20, ADR-1121 point 7) — every session cookie pair in the request across all
/// three names (`__Host-wrendns_session`, `wrendns_session`, `telltale_session`), preserving
/// duplicates.
pub(crate) fn session_cookies_in(headers: &HeaderMap) -> Vec<(&str, &str)> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .map(|(k, v)| (k.trim(), v.trim()))
        .filter(|(k, _)| *k == HOST_COOKIE || *k == COOKIE || *k == crate::legacy::SESSION_COOKIE)
        .collect()
}

/// REQ: API-906 (T31.20, BT-A12, ADR-1121 point 7) — `Set-Cookie` headers that expire every
/// session cookie name: `__Host-wrendns_session` host-only on `Path=/`, and `wrendns_session` /
/// `telltale_session` host-only plus every parent domain down to the registrable domain, across
/// every prefix of `path`.
pub(crate) fn clearing_session_cookies(host: &str, path: &str, https: bool) -> Vec<HeaderValue> {
    let bare_host = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.split(']').next())
        .unwrap_or_else(|| host.trim().split(':').next().unwrap_or(""))
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let mut domains: Vec<Option<String>> = vec![None];
    if !bare_host.is_empty()
        && bare_host.parse::<IpAddr>().is_err()
        && bare_host.contains('.')
        && bare_host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        let labels: Vec<&str> = bare_host.split('.').filter(|l| !l.is_empty()).collect();
        if labels.len() >= 2 {
            // Walk host and each parent down to two labels (capped at 8).
            let max_i = labels.len().saturating_sub(2);
            for i in 0..=max_i.min(7) {
                domains.push(Some(labels[i..].join(".")));
            }
        }
    }
    let clean_path = path.split('?').next().unwrap_or("/");
    let mut paths: Vec<String> = vec!["/".to_owned()];
    let mut cur = String::new();
    for seg in clean_path.split('/').filter(|s| !s.is_empty()).take(7) {
        if seg.bytes().any(|b| b == b';' || b.is_ascii_control()) {
            break;
        }
        cur.push('/');
        cur.push_str(seg);
        paths.push(cur.clone());
    }
    let secure = if https { "; Secure" } else { "" };
    let mut out = Vec::with_capacity(1 + 2 * domains.len() * paths.len());
    out.push(clear_host_cookie());
    for name in [COOKIE, crate::legacy::SESSION_COOKIE] {
        for dom in &domains {
            for p in &paths {
                let d_attr = dom
                    .as_deref()
                    .map_or_else(String::new, |d| format!("; Domain={d}"));
                if let Ok(v) = HeaderValue::from_str(&format!(
                    "{name}=; Max-Age=0; Path={p}; HttpOnly; SameSite=Strict{secure}{d_attr}"
                )) {
                    out.push(v);
                }
            }
        }
    }
    out
}

fn header_bytes(headers: &HeaderMap) -> usize {
    headers
        .iter()
        .map(|(k, v)| k.as_str().len() + v.as_bytes().len() + 4)
        .sum()
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn cookie_flood_response(host: &str) -> Response {
    let domain = host
        .trim()
        .split(':')
        .next()
        .filter(|h| !h.is_empty())
        .map_or_else(|| "this domain".to_owned(), escape_html);
    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>WrenDNS: too many cookies</title></head><body>\
         <h1>Too many cookies</h1>\
         <p>A site under {domain} set too many cookies for this browser, so WrenDNS cannot read its sign-in.</p>\
         <p>To clear them: open your browser's settings, find site data for {domain}, and remove it. Then sign in to WrenDNS again.</p>\
         </body></html>"
    );
    (
        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_SECURITY_POLICY, "default-src 'none'"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        body,
    )
        .into_response()
}

/// Normalizes `scheme://host[:port]` (dropping `:443` on https and `:80` on http) for exact
/// `Origin` comparison.
fn normalize_origin(scheme: &str, authority: &str) -> Option<String> {
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let auth = authority.trim().to_ascii_lowercase();
    if auth.is_empty() || auth.contains('/') || auth.contains('@') {
        return None;
    }
    let default_port = if scheme == "https" { ":443" } else { ":80" };
    let stripped = auth.strip_suffix(default_port).unwrap_or(&auth);
    Some(format!("{scheme}://{stripped}"))
}

fn target_origin(
    auth: &Auth,
    req_ext: &axum::http::Extensions,
    headers: &HeaderMap,
    uri: &axum::http::Uri,
    https: bool,
) -> Option<String> {
    let trusted_proxy = req_ext.get::<ConnectInfo<SocketAddr>>().is_some_and(|c| {
        let ip = c.0.ip().to_canonical();
        ip.is_loopback() || is_trusted_proxy(auth, ip)
    });
    let host = trusted_proxy
        .then(|| {
            headers
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(',').next())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .flatten()
        .or_else(|| {
            headers
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| uri.authority().map(axum::http::uri::Authority::as_str))?;
    normalize_origin(if https { "https" } else { "http" }, host)
}

fn origin_matches(origin_hdr: &str, expected: Option<&str>) -> bool {
    let Some(expected) = expected else {
        return false;
    };
    let Some((scheme, rest)) = origin_hdr.trim().split_once("://") else {
        return false;
    };
    normalize_origin(scheme, rest).as_deref() == Some(expected)
}

fn is_api_or_mcp(path: &str) -> bool {
    path == "/api/v1" || path.starts_with("/api/v1/") || path == "/mcp" || path.starts_with("/mcp/")
}

fn with_corp(mut resp: Response) -> Response {
    resp.headers_mut().insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    resp
}

/// REQ: API-906 (T31.20 AC 6 & AC 7, ADR-1121 point 7) — mandatory same-site protections on the
/// node's HTTP surface:
/// 1. 431 cookie-flood page when headers exceed 16 KiB.
/// 2. 400 `duplicate_session_cookie` when more than one session cookie arrives, clearing every
///    session cookie name across host, parent domains, and path prefixes (BT-A12).
/// 3. On `/api/v1` and `/mcp`: Fetch Metadata gate (`Sec-Fetch-Site` / `Sec-Fetch-Dest`), non-GET
///    `Origin` check, and `Cross-Origin-Resource-Policy: same-origin` on every response.
pub async fn same_site_gate(
    State(auth): State<AuthState>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if header_bytes(req.headers()) > MAX_HEADER_BYTES {
        return cookie_flood_response(host);
    }
    let path = req.uri().path().to_owned();
    let api_or_mcp = is_api_or_mcp(&path);
    let https = is_https(&auth, req.extensions(), req.headers());
    if session_cookies_in(req.headers()).len() > 1 {
        let mut resp = Problem::new(
            Code::DuplicateSessionCookie,
            "multiple session cookies were sent on the same request",
        )
        .hint("Your session cookies have been cleared; sign in again.")
        .into_response();
        for c in clearing_session_cookies(host, &path, https) {
            resp.headers_mut().append(header::SET_COOKIE, c);
        }
        return if api_or_mcp { with_corp(resp) } else { resp };
    }
    if api_or_mcp {
        let hdr_lower = |name: &str| {
            req.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_ascii_lowercase())
        };
        let sfs = hdr_lower("sec-fetch-site");
        let sfd = hdr_lower("sec-fetch-dest");
        let sfm = hdr_lower("sec-fetch-mode");
        let nav_doc = *req.method() == Method::GET
            && sfm.as_deref() == Some("navigate")
            && sfd.as_deref() == Some("document");
        let bad_site = matches!(sfs.as_deref(), Some("same-site" | "cross-site")) && !nav_doc;
        let bad_dest = matches!(
            sfd.as_deref(),
            Some("iframe" | "frame" | "object" | "embed")
        );
        if bad_site || bad_dest {
            return with_corp(
                Problem::new(
                    Code::CrossSiteRefused,
                    "cross-site or framed browser requests to the API are refused",
                )
                .hint("Open WrenDNS directly at its own origin.")
                .into_response(),
            );
        }
        // REQ: API-906 (T31.27, §8.3, §8.10) — refuse `Origin: null` on `/api/v1` and `/mcp` on
        // EVERY method and EVERY scheme so an opaque pass-through frame can never reach the node's
        // own API.
        if let Some(origin) = req
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
        {
            if origin.trim().eq_ignore_ascii_case("null") {
                return with_corp(
                    Problem::new(
                        Code::OriginNull,
                        "requests with Origin: null are refused on the node API",
                    )
                    .hint("Companion frames must use relative URLs under their /c/<id>/p/<pass>/ prefix.")
                    .into_response(),
                );
            }
            if *req.method() != Method::GET {
                let expected =
                    target_origin(&auth, req.extensions(), req.headers(), req.uri(), https);
                if !origin_matches(origin, expected.as_deref()) {
                    return with_corp(
                        Problem::new(
                            Code::OriginRefused,
                            "request Origin does not match this node's shell origin",
                        )
                        .hint("Send requests from this node's own web UI origin.")
                        .into_response(),
                    );
                }
            }
        }
    }
    let resp = next.run(req).await;
    if api_or_mcp { with_corp(resp) } else { resp }
}

pub(crate) fn presented(
    headers: &HeaderMap,
    https: bool,
) -> (Option<String>, Option<String>, Option<(String, String)>) {
    // REQ: API-906 (T31.20 AC 6, ADR-1121 point 7) — on HTTPS only `__Host-wrendns_session` is
    // accepted (old names `wrendns_session` and `telltale_session` are refused there); plain HTTP
    // keeps `wrendns_session` (and pre-rename `telltale_session`). Multiple session cookies of any
    // name are rejected (and cleared) by `same_site_gate` and never accepted here either.
    let cookies = session_cookies_in(headers);
    let session = if cookies.len() == 1 {
        let (name, val) = cookies[0];
        if https {
            (name == HOST_COOKIE).then(|| val.to_owned())
        } else {
            (name == COOKIE || name == crate::legacy::SESSION_COOKIE).then(|| val.to_owned())
        }
    } else {
        None
    };
    let authz = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let bearer = authz.strip_prefix("Bearer ").map(|t| t.trim().to_owned());
    let basic = authz.strip_prefix("Basic ").and_then(|b| {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b.trim())
            .ok()?;
        let s = String::from_utf8(raw).ok()?;
        let (u, p) = s.split_once(':')?;
        Some((u.to_owned(), p.to_owned()))
    });
    (session, bearer, basic)
}

/// REQ: API-006 (review 06 q2) — no change goes through while the audit log can't record it:
/// `Some` refusal for a change while [`Auth::audit_ready`] says no. MCP's own POST is a read;
/// its tools' writes come back through the middleware as their own requests.
async fn audit_gate(auth: &AuthState, method: &Method, path: &str) -> Option<Response> {
    let changes =
        !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) && path != "/mcp";
    if !changes {
        return None;
    }
    let a = Arc::clone(auth);
    match tokio::task::spawn_blocking(move || a.audit_ready()).await {
        Ok(Err(p)) => Some(p.into_response()),
        _ => None,
    }
}

/// Session-authenticated changes need the session's CSRF token in `X-CSRF-Token`: the
/// refusal, if this one doesn't have it.
fn csrf_rejected(principal: &Principal, method: &Method, headers: &HeaderMap) -> Option<Response> {
    let Via::Session { csrf, .. } = &principal.via else {
        return None;
    };
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return None;
    }
    let sent = headers
        .get("x-csrf-token")
        .map(HeaderValue::as_bytes)
        .unwrap_or_default();
    (!crypto::ct_eq(sent, csrf.as_bytes())).then(|| {
        Problem::new(Code::CsrfRejected, "missing or wrong X-CSRF-Token header")
            .hint("Send the csrfToken from sign-in (or GET /api/v1/auth/status) as X-CSRF-Token.")
            .into_response()
    })
}

/// Authenticates every request to the routes it wraps; puts the [`Principal`] in the
/// request extensions. Session-authenticated changes need the `X-CSRF-Token` header.
#[allow(clippy::too_many_lines)] // sequential credential, display, companion, CSRF, audit & agent checks
pub async fn authenticate(
    State(auth): State<AuthState>,
    mut req: axum::extract::Request,
    next: Next,
) -> Response {
    let headers = req.headers().clone();
    let relayed = super::is_relayed(req.extensions());
    let relay_ctx = req.extensions().get::<super::RelayContext>().copied();
    let https = is_https(&auth, req.extensions(), &headers);
    let ip = remote(&auth, req.extensions(), &headers);
    let client_ip = ip;
    // REQ: CLU-003 — a replayed identity request from another node (set only in-process).
    let forwarded = req
        .extensions()
        .get::<super::identity_forward::Forwarded>()
        .cloned();
    let fwd_session = forwarded.as_ref().and_then(|f| f.session.clone());
    // A proxied request that isn't trusted can't be break-glass: no address to check (ADR-944).
    let ip = (!break_glass_proxied(&auth, req.extensions(), &headers)).then_some(ip);
    let (session, bearer, basic) = presented(&headers, https);
    // REQ: AGT-008 (T7.4) — an OAuth access token from the MCP sign-in provider (a JWT, not a
    // WrenDNS token or companion token) is verified against the provider first.
    let oauth = match (&bearer, auth.oidc()) {
        (Some(t), Some(o))
            if o.mcp().is_some()
                && !t.starts_with("tt_")
                && !t.starts_with("wdt_")
                && t.split('.').count() == 3 =>
        {
            Some(o.verify_access_token(t, now()).await.map(|c| (o, c)))
        }
        _ => None,
    };
    // REQ: API-907 (T42.3, ADR-1123 points 1 and 6) - a link token works on its own few routes only, which
    // don't come through here. In clear it is spent, whatever it was sent to.
    if let Some(t) = &bearer
        && auth.links().knows(t)
    {
        if !relayed && !crate::device_link::gate::encrypted(&auth, req.extensions(), &headers) {
            let _ = crate::device_link::gate::expose(&auth, t.clone()).await;
        }
        if req.uri().path().trim_end_matches('/') == "/api/v1/alerts/companion" {
            let ip_s = ip.map(|a| a.to_string());
            auth.record_companion_alert_refusal("device_link_token", None, ip_s.as_deref(), None);
        }
        return Problem::new(
            Code::Forbidden,
            "a link token only reads and reports the state of its own computer",
        )
        .into_response();
    }
    let presented_token = bearer.is_some();
    let companion_token = bearer
        .as_deref()
        .filter(|t| t.trim().starts_with("wdt_"))
        .map(|t| zeroize::Zeroizing::new(t.to_owned()));
    let auth2 = Arc::clone(&auth);
    let mut result = blocking(move || {
        if let Some(s) = fwd_session {
            return auth2.forwarded_principal(&s, now()).map(Some);
        }
        if let Some(verified) = oauth {
            let (o, claims) = verified?;
            return auth2.oauth_principal(&o, &claims).map(Some);
        }
        let p = Presented {
            session: session.as_deref(),
            bearer: bearer.as_deref(),
            basic,
            https,
            remote: ip,
            relayed,
        };
        auth2.authenticate(&p, now())
    })
    .await;
    // REQ: API-906, CLU-003 (ADR-1234) — a replica asks the primary about a token it doesn't know.
    if let Some(t) = &companion_token {
        result = auth.settle_companion_token(t, result, now()).await;
    }
    let path = req.uri().path().to_owned();
    let mut principal = match result {
        Ok(Some(p)) => p,
        Ok(None) => {
            return challenge(&auth, &path, false, Problem::new(Code::Unauthorized, "sign in to use the API")
                .hint("Send a session cookie (POST /api/v1/auth/login), Authorization: Bearer <token>, or HTTP Basic if enabled for the user.")
                .into_response());
        }
        Err(p) => return challenge(&auth, &path, presented_token, p.into_response()),
    };
    principal.relay = relay_ctx;
    if let Some(f) = &forwarded {
        f.verified(&principal);
    }
    let method = req.method().clone();
    // REQ: API-906 (T31.21, §7.14.2, §7.14.5, §8.12) — companion tokens (`wdt_…`) are strictly
    // confined to `/api/v1/companions/self*` and the routes their granted scopes name. A rotated
    // old token is allowed only on `POST /api/v1/companions/self/token/rotated` (else 401
    // `token_rotated`).
    if let Some(comp) = &principal.companion
        && !super::companion_allows(&method, &path, comp)
    {
        if path == "/api/v1/alerts/companion" {
            let tid = match &principal.via {
                Via::Token { id } => Some(id.as_str()),
                _ => None,
            };
            let reason = if comp.rotated_pull_only {
                "token_rotated"
            } else {
                "missing_scope"
            };
            let ip_s = ip.map(|a| a.to_string());
            auth.record_companion_alert_refusal(reason, tid, ip_s.as_deref(), None);
        }
        if comp.rotated_pull_only {
            return Problem::new(
                Code::TokenRotated,
                "this companion token was rotated; pull the new token once at POST /api/v1/companions/self/token/rotated",
            )
            .into_response();
        }
        return Problem::new(
            Code::CompanionTokenRefused,
            format!("companion token cannot call {method} {path}"),
        )
        .hint("Companion tokens may only access /api/v1/companions/self* and routes matching their granted scopes.")
        .into_response();
    }
    // REQ: OBS-035 (T14.13) — a display session reads only what the wall shows.
    // REQ: API-906 (T31.21, §7.14.2) — a wall display calling a companion ticket route gets 403
    // `session_not_interactive`.
    if principal.display.is_some() && !super::display_allows(&method, &path) {
        let trimmed = path.trim_end_matches('/');
        if trimmed.starts_with("/api/v1/companions/") && trimmed.ends_with("/ticket") {
            return Problem::new(
                Code::SessionNotInteractive,
                "companion tickets require an interactive user session, not a wall display",
            )
            .into_response();
        }
        return Problem::new(Code::Forbidden, "a wall display can only show the wall")
            .hint("Sign in as a user for the rest of WrenDNS.")
            .into_response();
    }
    if let Some(refused) = csrf_rejected(&principal, &method, &headers) {
        return refused;
    }
    if let Some(refused) = audit_gate(&auth, &method, &path).await {
        return refused;
    }
    // REQ: AGT-004, AGT-005, AGT-009 — agent tokens: scopes, group, rate, reason, kill switch.
    if let (Some(grant), Via::Token { id }) = (principal.agent.as_mut(), &principal.via) {
        grant.client = headers
            .get("x-wrendns-client")
            .or_else(|| headers.get(crate::legacy::CLIENT))
            .and_then(|v| v.to_str().ok())
            .map(|c| {
                c.chars()
                    .filter(|ch| !ch.is_control())
                    .take(100)
                    .collect::<String>()
            })
            .filter(|c| !c.trim().is_empty());
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let why = reason(&headers);
        // REQ: AGT-009 (review 06-04) — a REST call the MCP server makes in-process for a
        // tool (only those carry `OnBehalfOf`) is part of a `/mcp` request that already took
        // from the bucket: an agent's rate counts tool calls, not the reads behind them.
        let in_process = req.extensions().get::<OnBehalfOf>().is_some();
        if let Err(p) = super::agent::check(
            auth.agents(),
            grant,
            id,
            req.method(),
            req.uri().path(),
            why.as_deref(),
            (!in_process).then_some(now_ms),
        ) {
            if path == "/api/v1/alerts/companion" {
                let ip_s = ip.map(|a| a.to_string());
                auth.record_companion_alert_refusal(
                    "agent_not_allowed",
                    Some(id),
                    ip_s.as_deref(),
                    None,
                );
            }
            return p.into_response();
        }
        // REQ: AGT-004 — a group-restricted agent's reads are narrowed to its group,
        // whatever `group` it asked for.
        if let Some(g) = &grant.group
            && matches!(
                req.uri().path(),
                "/api/v1/queries" | "/api/v1/queries/compare" | "/api/v1/stats/top"
            )
            && let Some(uri) = with_group(req.uri(), g)
        {
            *req.uri_mut() = uri;
        }
    }
    // REQ: CLU-003 (ADR-045 amended 2026-12-19) — agents, companions and wall displays never
    // change identities through another node; on a replica, a person's identity change goes to
    // the primary. A companion's own calls that do are the pull of its rotated token and its name key.
    if let Some(f) = &forwarded {
        let pull = matches!(
            super::identity_forward::identity_route(&method, &path),
            Some(
                super::identity_forward::IdentityRoute::CompanionPull
                    | super::identity_forward::IdentityRoute::CompanionNameKey
            )
        );
        if principal.agent.is_some()
            || (principal.companion.is_some() && !pull)
            || principal.display.is_some()
        {
            return Problem::new(
                Code::Forbidden,
                "agents can't change users, passwords, two-factor settings, or tokens",
            )
            .into_response();
        }
        // REQ: CLU-003 (owner decision 2026-12-29) — admin power needs the caller's password too.
        if let Err(p) = f.check_password(&auth, &principal, &method, &path).await {
            return p.into_response();
        }
    } else {
        match super::identity_forward::maybe_forward(
            &auth, &principal, req, client_ip, https, relayed,
        )
        .await
        {
            Ok(answer) => return answer,
            Err(r) => req = *r,
        }
    }
    req.extensions_mut().insert(principal);
    next.run(req).await
}

/// REQ: API-902 (ADR-956 §3) — [`authenticate`] for a request that may carry no credential at all:
/// the confirm route of a guarded change, which the admin opens on the *new* address with a
/// single-use token and no session (a new origin has none). A request that presents a cookie, a
/// token or Basic credentials is authenticated exactly as everywhere else (and a wrong one is
/// refused); one that presents none passes without a [`Principal`], and the handler then accepts
/// only a valid confirmation token.
pub async fn authenticate_optional(
    State(auth): State<AuthState>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let https = is_https(&auth, req.extensions(), req.headers());
    let (session, bearer, basic) = presented(req.headers(), https);
    if session.is_none() && bearer.is_none() && basic.is_none() {
        return next.run(req).await;
    }
    authenticate(State(auth), req, next).await
}

/// REQ: API-902 (ADR-956 §3) — the guarded confirm route's credentials. A request that carries a
/// `confirmToken` in its body is judged by the token alone: cookies are not scoped to a port, so on
/// a same-host address change the browser also sends the old session's cookie (stale, or without the
/// CSRF header), and that must not fail a valid token. A request without a token is authenticated as
/// [`authenticate_optional`] does (the handler then refuses it).
pub async fn authenticate_confirm(
    State(auth): State<AuthState>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let (parts, body) = req.into_parts();
    // The body is a few dozen bytes; a larger one is not a confirmation.
    let Ok(bytes) = axum::body::to_bytes(body, 8 * 1024).await else {
        return Problem::invalid("the request body is too large").into_response();
    };
    // The pending read (a GET, T27.14b) carries the token in a header instead.
    let token = parts
        .headers
        .contains_key(crate::guarded_api::CONFIRM_TOKEN_HEADER)
        || serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|v| v.get("confirmToken").map(serde_json::Value::is_string))
            .unwrap_or(false);
    // Only a session cookie is set aside: a bearer token or Basic credentials are still checked
    // (an agent's token is refused here as everywhere else).
    let https = is_https(&auth, &parts.extensions, &parts.headers);
    let (_, bearer, basic) = presented(&parts.headers, https);
    let req = axum::extract::Request::from_parts(parts, axum::body::Body::from(bytes));
    if token && bearer.is_none() && basic.is_none() {
        return next.run(req).await;
    }
    authenticate_optional(State(auth), req, next).await
}

/// REQ: AGT-008 (T7.4) — a 401 from `/mcp` tells MCP clients where to sign in (RFC 9728
/// `resource_metadata`), when OAuth for MCP is configured.
fn challenge(auth: &Auth, path: &str, token_sent: bool, mut resp: Response) -> Response {
    if resp.status() != axum::http::StatusCode::UNAUTHORIZED || !path.starts_with("/mcp") {
        return resp;
    }
    let Some(o) = auth.oidc().filter(|o| o.mcp().is_some()) else {
        return resp;
    };
    let error = if token_sent {
        ", error=\"invalid_token\""
    } else {
        ""
    };
    if let Ok(v) = HeaderValue::from_str(&format!(
        "Bearer resource_metadata=\"{}\"{error}",
        o.resource_metadata_url()
    )) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    resp
}

/// `uri` with its `group` query parameter replaced by `group`.
fn with_group(uri: &axum::http::Uri, group: &str) -> Option<axum::http::Uri> {
    let mut parts: Vec<String> = uri
        .query()
        .unwrap_or_default()
        .split('&')
        .filter(|kv| !kv.is_empty() && kv.split('=').next() != Some("group"))
        .map(str::to_owned)
        .collect();
    let mut enc = String::new();
    for b in group.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            enc.push(char::from(b));
        } else {
            let _ = std::fmt::Write::write_fmt(&mut enc, format_args!("%{b:02X}"));
        }
    }
    parts.push(format!("group={enc}"));
    format!("{}?{}", uri.path(), parts.join("&")).parse().ok()
}

async fn require(min: Role, req: axum::extract::Request, next: Next) -> Response {
    let Some(p) = req.extensions().get::<Principal>() else {
        return Problem::new(Code::Unauthorized, "sign in to use the API").into_response();
    };
    // REQ: API-004 (T36.3 AC 1, AC 4; ADR-1049 point 5) — built-in presets behave identically to
    // before; custom roles are checked per route against `(ObjectKind, Verb)` and never satisfy
    // `Role::Admin` or `never_for_agents` routes.
    if !p.is_custom_role {
        return if p.role >= min {
            next.run(req).await
        } else {
            Problem::new(
                Code::Forbidden,
                format!(
                    "this needs the {} role; you have {}",
                    min.as_str(),
                    p.role.as_str()
                ),
            )
            .into_response()
        };
    }
    if min == Role::Admin {
        return Problem::new(
            Code::Forbidden,
            format!("this needs the admin role; you have {}", p.role_name),
        )
        .into_response();
    }
    let method = req.method();
    let path = req.uri().path();
    if super::agent::never_for_agents(method, path)
        && !super::roles::is_companion_handoff(method, path)
    {
        return Problem::new(
            Code::Forbidden,
            format!(
                "custom role `{}` cannot access admin-only route {method} {path}",
                p.role_name
            ),
        )
        .into_response();
    }
    match super::roles::route_permission(method, path) {
        super::RoutePerm::Any => next.run(req).await,
        super::RoutePerm::Exact(kind, verb) => {
            if p.permissions.contains(kind, verb) {
                next.run(req).await
            } else {
                Problem::new(
                    Code::Forbidden,
                    format!(
                        "custom role `{}` lacks permission `{}:{}`",
                        p.role_name,
                        kind.as_str(),
                        verb.as_str()
                    ),
                )
                .into_response()
            }
        }
        super::RoutePerm::Upsert(kind) => {
            if p.permissions.contains(kind, super::Verb::Create)
                || p.permissions.contains(kind, super::Verb::Update)
            {
                next.run(req).await
            } else {
                Problem::new(
                    Code::Forbidden,
                    format!(
                        "custom role `{}` lacks `{}:create` or `{}:update`",
                        p.role_name,
                        kind.as_str(),
                        kind.as_str()
                    ),
                )
                .into_response()
            }
        }
        super::RoutePerm::AdminOnly => Problem::new(
            Code::Forbidden,
            format!(
                "this needs the admin role; custom role `{}` cannot access {method} {path}",
                p.role_name
            ),
        )
        .into_response(),
    }
}

pub async fn require_viewer(req: axum::extract::Request, next: Next) -> Response {
    require(Role::Viewer, req, next).await
}
pub async fn require_operator(req: axum::extract::Request, next: Next) -> Response {
    require(Role::Operator, req, next).await
}
pub async fn require_admin(req: axum::extract::Request, next: Next) -> Response {
    require(Role::Admin, req, next).await
}

/// REQ: API-004 (T36.3) — the role floor of the admin routes: the built-in `admin` role. No custom
/// role reaches it, whatever its permissions.
pub(crate) fn admin_floor(p: &Principal) -> Result<(), Problem> {
    if p.is_custom_role || p.role < Role::Admin {
        return Err(Problem::new(
            Code::Forbidden,
            format!("this needs the admin role; you have {}", p.role_name),
        ));
    }
    Ok(())
}

/// REQ: API-004, CLD-902 (T36.6 AC 3, ADR-1049) — enforces the `admin` role and refuses relayed
/// interactive sessions arriving over a hosted name unless `allow_remote_admin` is enabled or the
/// request arrived on a verified custom hostname.
pub async fn require_admin_guarded(
    State((backend, auth)): State<(crate::Shared, AuthState)>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let Some(p) = req.extensions().get::<Principal>() else {
        return Problem::new(Code::Unauthorized, "sign in to use the API").into_response();
    };
    if let Err(refused) = admin_floor(p) {
        return refused.into_response();
    }
    if super::is_relayed(req.extensions()) && matches!(p.via, Via::Session { .. }) {
        let host_class = auth.effective_host_class(p, req.headers(), req.extensions());
        let remote_admin_allowed = backend
            .cloud_backend()
            .is_some_and(|c| c.cloud_remote_admin_allowed() || c.cloud_remote_guarded_allowed());
        if host_class == super::HostClass::Hosted && !remote_admin_allowed {
            return Problem::new(
                Code::RemoteNotAllowed,
                "admin routes can't be used over a hosted name while remote admin is off",
            )
            .hint("Sign in on your local network, enable allow_remote_admin, or use a verified custom domain.")
            .into_response();
        }
    }
    next.run(req).await
}

pub(crate) fn principal(ext: &axum::http::Extensions) -> Result<Principal, Problem> {
    ext.get::<Principal>()
        .cloned()
        .ok_or_else(|| Problem::new(Code::Unauthorized, "sign in to use the API"))
}

pub(crate) fn session_cookie(s: &NewSession, ttl: u64, https: bool) -> HeaderValue {
    // REQ: API-004, API-906 (T36.6, T31.20 AC 6, ADR-1049 §4, ADR-1121 point 7) — emit
    // `__Host-wrendns_session` with `Path=/; Secure` (no Domain) on HTTPS; keep
    // `wrendns_session` on plain HTTP.
    let (name, secure) = if https {
        (HOST_COOKIE, "; Secure")
    } else {
        (COOKIE, "")
    };
    HeaderValue::from_str(&format!(
        "{name}={}; Path=/; HttpOnly; SameSite=Strict; Max-Age={ttl}{secure}",
        s.cookie
    ))
    .unwrap_or_else(|_| HeaderValue::from_static(""))
}

fn clear_host_cookie() -> HeaderValue {
    HeaderValue::from_static(
        "__Host-wrendns_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0; Secure",
    )
}

fn clear_cookie() -> HeaderValue {
    HeaderValue::from_static("wrendns_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
}

pub(crate) fn factor_cookie(value: &str, max_age: u64, https: bool) -> HeaderValue {
    let raw = if https {
        format!(
            "{HOST_FACTOR_COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}; Secure"
        )
    } else {
        format!(
            "{}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}",
            super::hosted::FACTOR_COOKIE
        )
    };
    HeaderValue::from_str(&raw).unwrap_or_else(|_| HeaderValue::from_static(""))
}

pub(crate) fn factor_cookie_from(headers: &HeaderMap) -> Option<String> {
    cookie(headers, HOST_FACTOR_COOKIE)
        .or_else(|| cookie(headers, super::hosted::FACTOR_COOKIE))
        .map(str::to_owned)
}

// ---- types

/// The signed-in user.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Me {
    pub id: i64,
    pub username: String,
    /// Effective role (`viewer`, `operator`, `admin`, or custom role name; a token's scope caps
    /// its owner's role).
    pub role: String,
    /// REQ: API-004 (T36.3) — effective `"<kind>:<verb>"` permissions for this principal.
    #[serde(default)]
    pub permissions: Vec<String>,
    /// REQ: API-004 (T36.3) — true when backed by a custom role rather than a built-in preset.
    #[serde(default, rename = "customRole")]
    pub custom_role: bool,
    pub totp_enabled: bool,
    pub allow_basic_api: bool,
    /// Unused recovery codes (when TOTP is on).
    pub recovery_codes_left: u64,
    /// How this request authenticated: `session`, `token`, or `basic`.
    pub via: String,
    /// REQ: OBS-035 (T14.13) — a wall display's session: the display's name. It shows only
    /// the wall.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
    /// REQ: API-910 (T43.7, design 8.4) — the sign-in provider of a user created by OIDC sign-in
    /// (no password here): the UI offers such an admin "Sign in again to update" instead of the
    /// password at an update's click.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_provider: Option<String>,
}

/// Whether setup is needed and who is signed in (public).
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuthStatus {
    /// No user exists yet: create the first admin with the setup token.
    pub setup_required: bool,
    pub authenticated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<Me>,
    /// For session sign-ins: send as `X-CSRF-Token` on changes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csrf_token: Option<String>,
    /// Password sign-in is offered to this client (off with `disable_local_login`, except
    /// from the break-glass admin networks).
    pub local_login: bool,
    /// OIDC providers: send the browser to `GET /api/v1/auth/oidc/{id}/start`.
    pub oidc: Vec<OidcButton>,
}

/// A "Sign in with ..." button.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OidcButton {
    pub id: String,
    /// Label.
    pub name: String,
}

/// `GET /auth/oidc/{id}/start` parameters.
#[derive(Debug, Clone, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(rename_all = "camelCase")]
pub struct OidcStart {
    /// UI route to return to after sign-in (`/#/queries`). Default `/#/`.
    pub return_to: Option<String>,
}

/// What the provider sends back to `GET /auth/oidc/{id}/callback`.
#[derive(Debug, Clone, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct OidcCallback {
    /// The authorization code from the provider.
    pub code: Option<String>,
    /// The value WrenDNS sent at the start, checked against the sign-in cookie.
    pub state: Option<String>,
    /// Set instead of `code` when the user cancelled or the provider refused.
    pub error: Option<String>,
    /// The provider's explanation of `error`.
    pub error_description: Option<String>,
}

/// Sign-out result for OIDC sessions.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LogoutResult {
    /// Send the browser here to also sign out at the provider.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logout_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SetupRequest {
    /// From the server log or `<data_dir>/setup-token`.
    pub setup_token: String,
    pub username: String,
    /// At least 10 characters.
    pub password: String,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
    /// 6-digit code from the authenticator app, when TOTP is on.
    pub totp: Option<String>,
    /// A recovery code instead of `totp`.
    pub recovery_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LoginResponse {
    pub user: Me,
    /// Send as `X-CSRF-Token` on every change made with this session.
    pub csrf_token: String,
    pub expires_unix_seconds: u64,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PasswordChange {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TotpSetup {
    /// For manual entry in an authenticator app.
    pub secret_base32: String,
    /// For a QR code.
    pub otpauth_url: String,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TotpCode {
    pub code: String,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PasswordConfirm {
    pub password: String,
}

/// Single-use recovery codes, shown once.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryCodes {
    pub codes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TokenInfo {
    pub id: String,
    pub name: String,
    /// `user` (acts with `scope`) or `agent` (acts with `scopes`; AGT-004).
    pub kind: TokenKind,
    /// For user tokens. Agent tokens show the closest equivalent.
    pub scope: Scope,
    /// For agent tokens: what it may do (e.g. `analytics:read`, `config:write:clients`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// For user tokens: the opt-in `backup:read` scope, which lets this token download a backup
    /// (every password hash, and with a passphrase every stored secret). Granted only by a
    /// signed-in admin session.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub backup_read: bool,
    /// For agent tokens: restricted to this client group.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// For agent tokens: requests per minute (default: `[agents] rate_per_minute`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_per_minute: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_unix_seconds: Option<u64>,
    pub created_unix_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_unix_seconds: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateToken {
    /// What it's for (`grafana`, `homepage-widget`, `claude-assistant`).
    pub name: String,
    /// `user` (default) or `agent`: an AI agent or automation, limited to `scopes`, rate
    /// limited, attributed as `agent:<name>` in the audit log, and switched off with
    /// `[agents] enabled = false`.
    pub kind: Option<TokenKind>,
    /// User tokens. Default: `read`.
    pub scope: Option<Scope>,
    /// User tokens with scope `admin`: also the opt-in `backup:read` scope, which lets the token
    /// call `GET` and `POST /api/v1/backup`. **A backup holds every password hash**, and with a
    /// passphrase every stored secret: the token can download all of it. Default: off; never in a
    /// preset; refused for agent tokens and companions; needs a signed-in built-in admin.
    #[serde(default)]
    pub backup_read: Option<bool>,
    /// Agent tokens: any of `analytics:read`, `querylog:read`, `config:read`,
    /// `config:write:clients`, `config:write:records`, `config:write:forwards`
    /// (`config:write:*` for all three), `ops:pause`, `ops:cache`, `ops:anomalies`,
    /// `cluster:admin`.
    /// Default: `analytics:read` and `config:read` (read-only, no query log). Each needs a
    /// role you have.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Agent tokens: only this client group's devices and queries.
    pub group: Option<String>,
    /// Agent tokens: requests per minute (default: `[agents] rate_per_minute`, 120).
    pub rate_per_minute: Option<u32>,
    /// Default: never expires.
    pub expires_in_days: Option<u32>,
}

/// Whether a token is for a person's scripts or for an agent (AGT-004).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum TokenKind {
    #[default]
    User,
    Agent,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NewToken {
    /// The token, shown only now: send as `Authorization: Bearer <token>`.
    pub token: String,
    pub info: TokenInfo,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserInfo {
    pub id: i64,
    pub username: String,
    /// Built-in role (`viewer`, `operator`, `admin`) or custom role name.
    pub role: String,
    pub disabled: bool,
    pub totp_enabled: bool,
    pub allow_basic_api: bool,
    pub created_unix_seconds: u64,
    /// The sign-in provider for users created by OIDC sign-in (they have no password here).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oidc_provider: Option<String>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateUser {
    pub username: String,
    pub password: String,
    /// Built-in role (`viewer`, `operator`, `admin`) or existing custom role name.
    pub role: String,
    /// Allow HTTP Basic on the API for scripts and scrapers (default false).
    pub allow_basic_api: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateUser {
    /// Built-in role (`viewer`, `operator`, `admin`) or existing custom role name.
    pub role: Option<String>,
    pub disabled: Option<bool>,
    pub allow_basic_api: Option<bool>,
    /// Set a new password (ends the user's sessions).
    pub password: Option<String>,
    /// Turn off the user's TOTP (if they lost their device).
    pub reset_totp: Option<bool>,
}

/// List wrapper.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Listed<T> {
    pub items: Vec<T>,
}

fn user_info(u: &User) -> UserInfo {
    UserInfo {
        id: u.id,
        username: u.username.clone(),
        role: u.role.clone(),
        disabled: u.disabled,
        totp_enabled: u.totp_enabled,
        allow_basic_api: u.allow_basic_api,
        created_unix_seconds: u.created,
        oidc_provider: u.oidc_provider.clone(),
    }
}

fn me(auth: &Auth, u: &User, p: Option<&Principal>) -> Result<Me, Problem> {
    let (role, permissions, custom_role) = if let Some(p) = p {
        (
            p.role_name.clone(),
            p.permissions.to_wire_strings(),
            p.is_custom_role,
        )
    } else {
        let resolved = auth.resolve_role(&u.role)?;
        (
            resolved.name.clone(),
            resolved.permissions.to_wire_strings(),
            resolved.is_custom(),
        )
    };
    Ok(Me {
        id: u.id,
        username: u.username.clone(),
        role,
        permissions,
        custom_role,
        totp_enabled: u.totp_enabled,
        allow_basic_api: u.allow_basic_api,
        recovery_codes_left: auth
            .state()
            .recovery_codes_left(u.id)
            .map_err(|e| Problem::internal(e.to_string()))?,
        via: match p.map(|p| &p.via) {
            Some(Via::Token { .. }) => "token",
            Some(Via::Basic) => "basic",
            _ => "session",
        }
        .to_owned(),
        display: p.and_then(|p| p.display.clone()),
        oidc_provider: u.oidc_provider.clone(),
    })
}

fn token_info(t: &wrendns_store::state::Token) -> TokenInfo {
    TokenInfo {
        id: t.id.clone(),
        name: t.name.clone(),
        kind: if t.agent_scopes.is_some() {
            TokenKind::Agent
        } else {
            TokenKind::User
        },
        scope: Scope::parse_stored(&t.scope).0.unwrap_or(Scope::Read),
        backup_read: t.agent_scopes.is_none() && Scope::parse_stored(&t.scope).1,
        scopes: t
            .agent_scopes
            .as_deref()
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default(),
        group: t.agent_group.clone(),
        rate_per_minute: t.agent_rate_per_minute,
        expires_unix_seconds: t.expires,
        created_unix_seconds: t.created,
        last_used_unix_seconds: t.last_used,
    }
}

#[allow(clippy::needless_pass_by_value)] // used as `map_err(db)`
fn db(e: wrendns_store::state::StateError) -> Problem {
    Problem::internal(e.to_string())
}

// ---- routers

/// Routes that need no sign-in: status, first-run setup, sign-in. The OIDC callback also takes an
/// update proof's return to the primary (REQ: API-910), so it carries the backend.
pub fn public(auth: AuthState, backend: crate::Shared) -> Router {
    Router::new()
        .route("/api/v1/auth/status", get(status))
        .route("/api/v1/auth/setup", post(setup))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/display", post(open_display))
        .route("/api/v1/auth/oidc/{id}/start", get(oidc_start))
        .with_state(Arc::clone(&auth))
        .merge(
            Router::new()
                .route("/api/v1/auth/oidc/{id}/callback", get(oidc_callback))
                .with_state((auth, backend)),
        )
}

/// Routes for any signed-in user (their own session, password, TOTP, tokens).
pub fn self_service(auth: AuthState) -> Router {
    Router::new()
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/auth/me", get(get_me))
        .route("/api/v1/auth/password", post(change_password))
        .route("/api/v1/auth/totp/setup", post(totp_setup))
        .route("/api/v1/auth/totp/enable", post(totp_enable))
        .route("/api/v1/auth/totp/disable", post(totp_disable))
        .route("/api/v1/tokens", get(list_tokens).post(create_token))
        .route("/api/v1/tokens/{id}", delete(delete_token))
        .with_state(auth)
}

/// Admin-only user management and the audit log.
pub fn admin(backend: crate::Shared, auth: AuthState) -> Router {
    let role_assign = Router::new()
        .route("/api/v1/users", post(create_user))
        .route("/api/v1/users/{id}", patch(update_user))
        .with_state((backend, Arc::clone(&auth)));
    Router::new()
        .route("/api/v1/users", get(list_users))
        .route("/api/v1/users/{id}", delete(delete_user))
        .route("/api/v1/users/{id}/tokens", get(user_tokens))
        .route(
            "/api/v1/users/{id}/tokens/{token}",
            delete(revoke_user_token),
        )
        .route("/api/v1/audit", get(audit_log))
        .route("/api/v1/audit/verify", get(audit_verify))
        // REQ: OBS-035 (T14.13) — wall displays.
        .route("/api/v1/displays", get(list_displays).post(create_display))
        .route("/api/v1/displays/{id}", delete(revoke_display))
        .with_state(auth)
        .merge(role_assign)
}

/// One audit-log entry.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditInfo {
    /// Position in the chain, from 1.
    pub seq: u64,
    /// RFC 3339.
    pub time: String,
    pub ts_unix_seconds: u64,
    /// A username, `token:<name> (owner: <user>)`, or a system name (`setup-token`,
    /// `bootstrap`, `lockout`, `reload`).
    pub actor: String,
    /// `session`, `token`, `basic`, or `system`.
    pub actor_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote: Option<String>,
    /// `auth.login`, `auth.lockout`, `user.create`, `user.update`, `user.delete`,
    /// `user.password`, `user.totp.enable`, `user.totp.disable`, `token.create`,
    /// `token.revoke`, `config.reload`.
    pub action: String,
    pub target: String,
    /// Details (what changed, as `{field: {from, to}}` for updates). Never secrets.
    #[schema(value_type = Object)]
    pub detail: serde_json::Value,
    /// The caller's `X-Wrendns-Reason`, when sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// BLAKE3 of the previous entry's hash and this entry (hex).
    pub hash: String,
}

/// A page of the audit log, newest first.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditPage {
    pub items: Vec<AuditInfo>,
    /// Pass as `cursor` for older entries; absent at the start of the log.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Result of checking the hash chain.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditVerify {
    pub entries: u64,
    /// Every entry's hash and link checks out.
    pub ok: bool,
    /// The first entry that was changed, removed, or reordered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_bad_seq: Option<u64>,
    /// Hash of the newest entry (hex). Record it elsewhere to detect truncation later.
    pub head_hash: String,
}

/// Query parameters for `GET /audit`.
#[derive(Debug, Clone, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AuditParams {
    /// Entries per page (1–500, default 100).
    pub limit: Option<usize>,
    /// From a previous page's `nextCursor`.
    pub cursor: Option<String>,
    /// An action or prefix (`user.`, `token.create`).
    pub action: Option<String>,
    /// Exactly this actor.
    pub actor: Option<String>,
}

fn audit_info(e: wrendns_store::state::AuditEntry) -> AuditInfo {
    AuditInfo {
        seq: e.seq,
        time: crate::time::format_us(e.ts.saturating_mul(1_000_000)),
        ts_unix_seconds: e.ts,
        actor: e.actor,
        actor_kind: e.actor_kind,
        remote: e.remote,
        action: e.action,
        target: e.target,
        detail: serde_json::from_str(&e.detail).unwrap_or(serde_json::Value::Null),
        reason: e.reason,
        hash: crypto::hex(&e.hash),
    }
}

/// The audit log (admin).
///
/// Every change to users, passwords, two-factor sign-in, and API tokens, sign-ins and
/// lockouts, and configuration reloads, newest first, with who (attributed to the token and
/// its owner for API tokens), from where, why (`X-Wrendns-Reason`), and what changed. Append-only and
/// hash-chained; check it with GET /audit/verify.
#[utoipa::path(get, path = "/api/v1/audit", tag = "auth", params(AuditParams),
    responses((status = 200, body = AuditPage, description = "The result."), (status = 400, body = Problem, description = "Invalid request: problem+json says which parameter and how to fix it."), (status = 403, body = Problem, description = "Signed in, but not allowed to do this (role, token scope, or agent restriction).")))]
pub(crate) async fn audit_log(
    State(auth): State<AuthState>,
    axum::extract::Query(q): axum::extract::Query<AuditParams>,
) -> Result<Json<AuditPage>, Problem> {
    let limit = q.limit.unwrap_or(100);
    if !(1..=500).contains(&limit) {
        return Err(Problem::invalid("`limit`: 1 to 500"));
    }
    let before = match &q.cursor {
        None => None,
        Some(c) => Some(c.parse::<u64>().map_err(|_| {
            Problem::invalid("`cursor`: not a cursor from this API")
                .hint("Pass the nextCursor value from the previous page unchanged.")
        })?),
    };
    blocking(move || {
        let rows = auth
            .state()
            .audit_page(before, limit, q.action.as_deref(), q.actor.as_deref())
            .map_err(db)?;
        let next_cursor = (rows.len() == limit)
            .then(|| rows.last().map(|e| e.seq.to_string()))
            .flatten()
            .filter(|s| s != "1");
        Ok(Json(AuditPage {
            items: rows.into_iter().map(audit_info).collect(),
            next_cursor,
        }))
    })
    .await
}

/// Verify the audit log (admin).
///
/// Recomputes every entry's hash and link. `ok: false` with `firstBadSeq` means the log was
/// edited at or before that entry outside WrenDNS. Compare `headHash` with a value you
/// saved earlier to detect removed entries at the end.
#[utoipa::path(get, path = "/api/v1/audit/verify", tag = "auth",
    responses((status = 200, body = AuditVerify, description = "The result."), (status = 403, body = Problem, description = "Signed in, but not allowed to do this (role, token scope, or agent restriction).")))]
pub(crate) async fn audit_verify(
    State(auth): State<AuthState>,
) -> Result<Json<AuditVerify>, Problem> {
    blocking(move || {
        let v = auth.state().audit_verify().map_err(db)?;
        Ok(Json(AuditVerify {
            entries: v.entries,
            ok: v.first_bad.is_none(),
            first_bad_seq: v.first_bad,
            head_hash: crypto::hex(&v.head),
        }))
    })
    .await
}

// ---- handlers

/// Sign-in state.
///
/// Whether first-run setup is needed, and who the request is signed in as (if anyone),
/// with the session's CSRF token. Public; the UI calls it on load.
#[utoipa::path(get, path = "/api/v1/auth/status", tag = "auth",
    responses((status = 200, body = AuthStatus, description = "The result.")))]
pub(crate) async fn status(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
) -> Result<Json<AuthStatus>, Problem> {
    let relayed = super::is_relayed(&req_ext);
    let https = is_https(&auth, &req_ext, &headers);
    let (session, bearer, basic) = presented(&headers, https);
    let ip = remote(&auth, &req_ext, &headers);
    let proxied = break_glass_proxied(&auth, &req_ext, &headers);
    let p_ip = (!proxied).then_some(ip);
    blocking(move || {
        let setup_required = auth.setup_required()?;
        let p = Presented {
            session: session.as_deref(),
            bearer: bearer.as_deref(),
            basic,
            https,
            remote: p_ip,
            relayed,
        };
        let who = auth.authenticate(&p, now()).ok().flatten();
        let (user, csrf) = match &who {
            Some(p) => {
                let u = auth.state().user(p.user_id).map_err(db)?;
                let csrf = match &p.via {
                    Via::Session { csrf, .. } => Some(csrf.clone()),
                    _ => None,
                };
                (u.map(|u| me(&auth, &u, Some(p))).transpose()?, csrf)
            }
            None => (None, None),
        };
        let oidc = auth.oidc().map_or_else(Vec::new, |o| {
            o.providers()
                .into_iter()
                .map(|(id, name)| OidcButton { id, name })
                .collect()
        });
        Ok(Json(AuthStatus {
            setup_required,
            authenticated: user.is_some(),
            user,
            csrf_token: csrf,
            local_login: !relayed && !proxied && auth.local_login_allowed(ip),
            oidc,
        }))
    })
    .await
}

/// REQ: CLD-901 (`spec/14` §12.2) — refuses an endpoint over the cloud relay with 403
/// `remote_not_allowed`.
pub(crate) fn refuse_relayed(ext: &axum::http::Extensions, what: &str) -> Result<(), Problem> {
    if super::is_relayed(ext) {
        return Err(Problem::new(
            Code::RemoteNotAllowed,
            format!("{what} can't be done through the remote connection"),
        )
        .hint("Sign in to the node's own web UI on your local network."));
    }
    Ok(())
}

/// Create the first admin.
///
/// Only while no user exists. `setupToken` is saved in `<data_dir>/setup-token` at startup
/// (`wrendns auth setup-token` prints it; the log names the file, not the token). Signs the
/// new admin in (sets the session cookie).
#[utoipa::path(post, path = "/api/v1/auth/setup", tag = "auth", request_body = SetupRequest,
    responses((status = 201, body = LoginResponse, description = "Created."), (status = 401, body = Problem, description = "Not signed in, or the credentials are wrong."),
        (status = 409, body = Problem, description = "Setup is already done.")))]
pub(crate) async fn setup(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    b: Result<Json<SetupRequest>, JsonRejection>,
) -> Result<Response, Problem> {
    // REQ: CLD-901 (`spec/14` §12.2) — first-run setup is refused over the relay.
    refuse_relayed(&req_ext, "first-run setup")?;
    let r = body(b)?;
    let ip = remote(&auth, &req_ext, &headers);
    let https = is_https(&auth, &req_ext, &headers);
    let made_on_lan = request_is_lan(&auth, &req_ext, &headers);
    let ttl = auth.settings().session_ttl_secs;
    let (user, sess, info) = blocking(move || {
        let user = auth.setup(&r.setup_token, &r.username, &r.password, now())?;
        let sess = auth.start_session_with_meta(
            &user,
            ip,
            now(),
            wrendns_store::state::SessionMeta {
                made_on_lan,
                ..wrendns_store::state::SessionMeta::default()
            },
        )?;
        let info = me(&auth, &user, None)?;
        Ok((user, sess, info))
    })
    .await?;
    let _ = user;
    Ok((
        StatusCode::CREATED,
        [(header::SET_COOKIE, session_cookie(&sess, ttl, https))],
        Json(LoginResponse {
            user: info,
            csrf_token: sess.csrf,
            expires_unix_seconds: sess.expires,
        }),
    )
        .into_response())
}

/// Sign in.
///
/// Username and password, plus `totp` (or `recoveryCode`) when two-factor sign-in is on:
/// without it the answer is 401 `totp_required`. Sets an `HttpOnly; SameSite=Strict` session
/// cookie and returns the CSRF token to send as `X-CSRF-Token` on changes. Repeated failures
/// lock the username and the address out for a while (429). At most four password checks run
/// at once; beyond that the answer is 503 with Retry-After, which isn't a failed sign-in.
#[utoipa::path(post, path = "/api/v1/auth/login", tag = "auth", request_body = LoginRequest,
    responses((status = 200, body = LoginResponse, description = "The result."), (status = 401, body = Problem, description = "Not signed in, or the credentials are wrong."),
        (status = 429, body = Problem, description = "Too many requests: wait for Retry-After seconds."),
        (status = 503, body = Problem, description = "Busy checking other sign-ins: retry after Retry-After seconds (not counted as a failure).")))]
pub(crate) async fn login(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    b: Result<Json<LoginRequest>, JsonRejection>,
) -> Result<Response, Problem> {
    let r = body(b)?;
    let ip = remote(&auth, &req_ext, &headers);
    // REQ: CLD-901 (`spec/14` §12.2; T36.4 AC 2, AC 3) — local password sign-in and break-glass
    // are refused over the relay; failures count by reported IP (5 attempts -> 429 rate_limited).
    if super::is_relayed(&req_ext) {
        let relay = req_ext.get::<super::RelayContext>().copied();
        let problem =
            match blocking(move || Ok(auth.relayed_login_refusal(ip, relay.as_ref(), now()))).await
            {
                Ok(p) | Err(p) => p,
            };
        return Err(problem);
    }
    if break_glass_proxied(&auth, &req_ext, &headers) {
        return Err(Auth::local_login_refused());
    }
    let https = is_https(&auth, &req_ext, &headers);
    let made_on_lan = request_is_lan(&auth, &req_ext, &headers);
    let ttl = auth.settings().session_ttl_secs;
    let (sess, info) = blocking(move || {
        let user = auth.login(
            &r.username,
            &r.password,
            r.totp.as_deref(),
            r.recovery_code.as_deref(),
            ip,
            now(),
        )?;
        let sess = auth.start_session_with_meta(
            &user,
            ip,
            now(),
            wrendns_store::state::SessionMeta {
                made_on_lan,
                ..wrendns_store::state::SessionMeta::default()
            },
        )?;
        // REQ: API-006 — sign-ins are audited (failures only when they lock an account).
        let who = Actor {
            name: user.username.clone(),
            kind: "session",
            remote: Some(ip.to_string()),
            reason: None,
            relay: None,
        };
        auth.record(&who, "auth.login", &user.username, &serde_json::json!({}));
        Ok((sess, me(&auth, &user, None)?))
    })
    .await?;
    Ok((
        [(header::SET_COOKIE, session_cookie(&sess, ttl, https))],
        Json(LoginResponse {
            user: info,
            csrf_token: sess.csrf,
            expires_unix_seconds: sess.expires,
        }),
    )
        .into_response())
}

/// REQ: OBS-035 (T14.13) — a wall display token, as an admin sees it (never its secret).
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DisplayInfo {
    pub id: String,
    pub name: String,
    /// The addresses it may be used from (empty: anywhere).
    pub networks: Vec<String>,
    /// Who made it.
    pub owner: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_unix_seconds: Option<u64>,
    pub created_unix_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_unix_seconds: Option<u64>,
}

/// `POST /api/v1/displays`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateDisplay {
    /// What it's for (`hallway`): 1–64 characters.
    pub name: String,
    /// Only from these addresses or networks (`10.20.2.0/24`, `10.0.0.5`); at most 16.
    #[serde(default)]
    pub networks: Vec<String>,
    /// Ends after this many days (default: when revoked).
    pub expires_in_days: Option<u32>,
}

/// A new display: its link's code, shown only in this response.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NewDisplay {
    /// Open `#/display?code=<code>` on the wall's browser (the code stays in the address's
    /// fragment, which browsers don't send).
    pub code: String,
    /// The UI path to open, for convenience: `#/display?code=…`.
    pub link: String,
    pub info: DisplayInfo,
}

/// `POST /api/v1/auth/display`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenDisplay {
    /// The code from the display's link.
    pub code: String,
}

/// A display session opened.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DisplayOpened {
    pub name: String,
    pub csrf_token: String,
    pub expires_unix_seconds: u64,
}

fn display_info(auth: &Auth, t: &wrendns_store::state::Token) -> DisplayInfo {
    DisplayInfo {
        id: t.id.clone(),
        name: t.name.clone(),
        networks: t
            .display_networks
            .as_deref()
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_owned)
            .collect(),
        owner: auth
            .state()
            .user(t.user_id)
            .ok()
            .flatten()
            .map_or_else(|| format!("#{}", t.user_id), |u| u.username),
        expires_unix_seconds: t.expires,
        created_unix_seconds: t.created,
        last_used_unix_seconds: t.last_used,
    }
}

/// Open a wall display.
///
/// REQ: OBS-035 (T14.13) — exchanges a display link's code for a display session (a cookie),
/// from an address the display allows. The session reads only what the wall shows (the
/// statistics, the flow, the service level, the heatmaps, the change markers, the live tail),
/// lasts until the display is revoked or expires (no idle limit), and is checked against the
/// display's networks on every request. Failed codes count toward the address's sign-in
/// lockout. Audited as `display.open`.
#[utoipa::path(post, path = "/api/v1/auth/display", tag = "auth", request_body = OpenDisplay,
    responses((status = 200, body = DisplayOpened, description = "Opened: the cookie is set."),
        (status = 401, body = Problem, description = "The code isn't valid (revoked, expired, or mistyped)."),
        (status = 403, body = Problem, description = "Not from this address: the display is limited to some networks."),
        (status = 429, body = Problem, description = "Too many failed attempts from this address.")))]
pub(crate) async fn open_display(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    b: Result<Json<OpenDisplay>, JsonRejection>,
) -> Result<Response, Problem> {
    // REQ: CLD-901 (`spec/14` §12.2; T36.4 AC 8) — wall display links are LAN-only and refused
    // over the relay.
    refuse_relayed(&req_ext, "opening a wall display")?;
    let r = body(b)?;
    let ip = remote(&auth, &req_ext, &headers);
    let https = is_https(&auth, &req_ext, &headers);
    let (sess, name) = blocking(move || {
        let now = now();
        let (sess, name) = auth.open_display(&r.code, ip, now)?;
        let who = Actor {
            name: format!("display:{name}"),
            kind: "session",
            remote: Some(ip.to_string()),
            reason: None,
            relay: None,
        };
        auth.record(&who, "display.open", &name, &serde_json::json!({}));
        Ok((sess, name))
    })
    .await?;
    let ttl = sess.expires.saturating_sub(now());
    Ok((
        [(header::SET_COOKIE, session_cookie(&sess, ttl, https))],
        Json(DisplayOpened {
            name,
            csrf_token: sess.csrf,
            expires_unix_seconds: sess.expires,
        }),
    )
        .into_response())
}

/// Wall displays (admin).
///
/// REQ: OBS-035 (T14.13) — every display token, whoever made it: name, networks, owner, expiry,
/// and last use. The codes are never shown again.
#[utoipa::path(get, path = "/api/v1/displays", tag = "auth",
    responses((status = 200, body = Listed<DisplayInfo>, description = "The displays."),
        (status = 403, body = Problem, description = "Signed in, but not allowed to do this (role, token scope, or agent restriction).")))]
pub(crate) async fn list_displays(
    State(auth): State<AuthState>,
) -> Result<Json<Listed<DisplayInfo>>, Problem> {
    blocking(move || {
        let items = auth.state().display_tokens().map_err(db)?;
        Ok(Json(Listed {
            items: items.iter().map(|t| display_info(&auth, t)).collect(),
        }))
    })
    .await
}

/// Make a wall display (admin).
///
/// REQ: OBS-035 (T14.13) — a revocable display token for `#/wall` on an unattended screen:
/// open the returned `link` once on its browser and it stays signed in, able to read only what
/// the wall shows, from the given `networks` if any, until revoked or `expiresInDays`. The code
/// is shown only in this response. Audited as `display.create`. Needs a signed-in session: API tokens and Basic credentials get 403.
#[utoipa::path(post, path = "/api/v1/displays", tag = "auth", request_body = CreateDisplay,
    responses((status = 201, body = NewDisplay, description = "Created."),
        (status = 400, body = Problem, description = "Invalid request: problem+json says which parameter and how to fix it."),
        (status = 403, body = Problem, description = "Signed in, but not allowed to do this (role, token scope, or agent restriction).")))]
pub(crate) async fn create_display(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    b: Result<Json<CreateDisplay>, JsonRejection>,
) -> Result<(StatusCode, Json<NewDisplay>), Problem> {
    refuse_relayed(&req_ext, "managing wall displays")?;
    // REQ: CLU-003 (T9.1) — on a replica, identities come from the primary.
    auth.identity_writable()?;
    let r = body(b)?;
    let p = principal(&req_ext)?;
    Auth::require_session(&p)?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        let name = r.name.trim();
        if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
            return Err(Problem::invalid("`name`: 1-64 characters"));
        }
        let nets = super::parse_networks(&r.networks)
            .map_err(|e| Problem::invalid(format!("`networks`: {e}")))?;
        let networks: Vec<String> = nets.iter().map(|(n, l)| format!("{n}/{l}")).collect();
        let (id, secret) = (crypto::random_id(), crypto::random_secret());
        let now = now();
        let expires = r.expires_in_days.map(|d| now.saturating_add(u64::from(d.max(1)) * 86_400));
        auth.state()
            .create_token(
                &id,
                p.user_id,
                name,
                &crypto::secret_hash(&secret),
                Scope::Read.as_str(),
                expires,
                now,
            )
            .map_err(db)?;
        let joined = networks.join(" ");
        // T10.7 — never leave a half-made token behind (its secret is never shown).
        if let Err(e) = auth
            .state()
            .set_token_display(&id, (!joined.is_empty()).then_some(joined.as_str()))
        {
            let _ = auth.state().delete_token(&id, p.user_id);
            return Err(db(e));
        }
        let t = auth
            .state()
            .token(&id)
            .map_err(db)?
            .ok_or_else(|| Problem::internal("display vanished"))?;
        auth.record(
            &auth.actor(&p, ip, why),
            "display.create",
            &id,
            &serde_json::json!({ "name": name, "networks": networks, "expiresUnixSeconds": expires }),
        );
        let code = format!("tt_{id}_{secret}");
        Ok((
            StatusCode::CREATED,
            Json(NewDisplay {
                link: format!("#/display?code={code}"),
                code,
                info: display_info(&auth, &t),
            }),
        ))
    })
    .await
}

/// Revoke a wall display (admin).
///
/// REQ: OBS-035 (T14.13) — ends the display's sessions at once (the wall shows the sign-in
/// page). Audited as `display.revoke`.
#[utoipa::path(delete, path = "/api/v1/displays/{id}", tag = "auth",
    params(("id" = String, Path, description = "Display ID")),
    responses((status = 204, description = "Revoked."),
        (status = 403, body = Problem, description = "Signed in, but not allowed to do this (role, token scope, or agent restriction)."),
        (status = 404, body = Problem, description = "Not found.")))]
pub(crate) async fn revoke_display(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    Path(id): Path<String>,
) -> Result<StatusCode, Problem> {
    refuse_relayed(&req_ext, "managing wall displays")?;
    auth.identity_writable()?;
    let p = principal(&req_ext)?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        let name = auth.state().token(&id).map_err(db)?.map(|t| t.name);
        if !auth.state().delete_display_token(&id).map_err(db)? {
            return Err(Problem::not_found(format!("no wall display `{id}`")));
        }
        let ended = auth.state().delete_display_sessions(&id).map_err(db)?;
        auth.record(
            &auth.actor(&p, ip, why),
            "display.revoke",
            &id,
            &serde_json::json!({ "name": name, "sessionsEnded": ended }),
        );
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// Sign out.
///
/// Ends this session and clears the cookie. With a token or Basic, does nothing but succeed.
#[utoipa::path(post, path = "/api/v1/auth/logout", tag = "auth",
    responses((status = 204, description = "Signed out."),
        (status = 200, body = LogoutResult, description = "Signed out of an OIDC session: send the browser to `logoutUrl` to sign out at the provider too.")))]
pub(crate) async fn logout(
    State(auth): State<AuthState>,
    req_ext: axum::http::Extensions,
) -> Result<Response, Problem> {
    let p = principal(&req_ext)?;
    let Via::Session { id_hash, .. } = p.via else {
        return Ok(StatusCode::NO_CONTENT.into_response());
    };
    let logout_url = blocking(move || {
        let provider = auth
            .state()
            .session(&id_hash)
            .map_err(db)?
            .and_then(|s| s.oidc_provider);
        auth.end_session_with_reason(&id_hash, "signed_out", now())?;
        Ok(provider.and_then(|id| auth.oidc()?.logout_url(&id)))
    })
    .await?;
    let cookie = axum::response::AppendHeaders([
        (header::SET_COOKIE, clear_host_cookie()),
        (header::SET_COOKIE, clear_cookie()),
        (header::SET_COOKIE, crate::legacy::clear_session_cookie()),
    ]);
    Ok(match logout_url {
        // REQ: API-004 — RP-initiated logout: the UI sends the browser on to the provider.
        Some(url) => (
            cookie,
            Json(LogoutResult {
                logout_url: Some(url),
            }),
        )
            .into_response(),
        None => (StatusCode::NO_CONTENT, cookie).into_response(),
    })
}

fn flow_cookie(value: &str, max_age: u64, https: bool) -> HeaderValue {
    // REQ: API-004 (T36.6, ADR-1049 §4) — `__Host-wrendns_oidc` requires `Path=/; Secure` (no
    // Domain) on HTTPS; keep the legacy path-scoped cookie name on plain HTTP.
    let raw = if https {
        format!(
            "{HOST_FLOW_COOKIE}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}; Secure"
        )
    } else {
        format!(
            "{}={value}; Path=/api/v1/auth/oidc; HttpOnly; SameSite=Lax; Max-Age={max_age}",
            super::oidc::FLOW_COOKIE
        )
    };
    HeaderValue::from_str(&raw).unwrap_or_else(|_| HeaderValue::from_static(""))
}

fn wants_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("application/json") && !a.contains("text/html"))
}

fn percent_encode(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// REQ: API-906 (T31.27, §8.10) — returns true if a relative redirect target would land under
/// `/c` or `/c/` (including percent-encoded `/%63`), which node redirects must never target.
#[must_use]
pub fn targets_companion_prefix(path: &str) -> bool {
    let before_q = path.split(['?', '#']).next().unwrap_or(path);
    let lower = before_q.to_ascii_lowercase();
    lower == "/c"
        || lower.starts_with("/c/")
        || lower == "/%63"
        || lower.starts_with("/%63/")
        || lower.starts_with("//c/")
}

pub(crate) fn to_ui(path: &str) -> Response {
    let safe = if targets_companion_prefix(path) {
        "/"
    } else {
        path
    };
    let mut r = StatusCode::FOUND.into_response();
    if let Ok(v) = HeaderValue::from_str(safe) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r
}

/// Where a failed sign-in lands: the sign-in page with the reason.
fn login_error(message: &str) -> Response {
    to_ui(&format!("/#/?loginError={}", percent_encode(message)))
}

/// Whether the request is a browser's page navigation (`Accept` names `text/html`).
fn wants_html(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/html"))
}

fn hosted_problem_response(headers: &HeaderMap, p: Problem) -> Response {
    if wants_json(headers) {
        return p.into_response();
    }
    let code_str = serde_json::to_value(p.code)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "forbidden".into());
    let mut r = to_ui(&format!(
        "/#/?loginError={}&code={}",
        percent_encode(&p.detail),
        percent_encode(&code_str)
    ));
    if let Ok(v) = HeaderValue::from_str(&code_str) {
        r.headers_mut().insert("x-wrendns-error", v);
    }
    r
}

/// Start signing in with an OIDC provider.
///
/// Redirects the browser to the provider (Authorization Code + PKCE). The provider sends it
/// back to `/api/v1/auth/oidc/{id}/callback`, which signs in and returns to `returnTo`.
/// Browsers only: link a "Sign in with ..." button here.
#[utoipa::path(get, path = "/api/v1/auth/oidc/{id}/start", tag = "auth",
    params(("id" = String, Path, description = "Provider ID"), OidcStart),
    responses((status = 302, description = "To the provider's sign-in page."),
        (status = 403, body = Problem, description = "Refused (for example, an active CT alert blocks relayed sign-in)."),
        (status = 404, body = Problem, description = "Not found."),
        (status = 429, body = Problem, description = "This client already has the most sign-ins in progress that one address may have: wait for Retry-After seconds, or finish one."),
        (status = 503, body = Problem, description = "Not available on this node right now.")))]
pub(crate) async fn oidc_start(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    Path(id): Path<String>,
    axum::extract::Query(q): axum::extract::Query<OidcStart>,
) -> Response {
    let Some(oidc) = auth.oidc() else {
        return login_error("sign-in providers aren't configured");
    };
    // REQ: API-004, CLD-902 (T36.6 AC 8) — block relayed hosted sign-in while a CT alert is active.
    if oidc.is_hosted(&id) && super::is_relayed(&req_ext) && auth.ct_alert_active() {
        return hosted_problem_response(
            &headers,
            Problem::new(
                Code::CtAlertActive,
                "relayed sign-in is blocked while an unacknowledged Certificate Transparency alert is active",
            )
            .hint("Inspect and acknowledge the CT alert on your local network before signing in remotely."),
        );
    }
    let back = super::oidc::safe_return(q.return_to.as_deref());
    let raw_host = super::hosted::request_host(&headers).map(str::to_owned);
    let verified_custom = auth
        .hosted_settings()
        .map(|s| s.verified_custom_hosts)
        .unwrap_or_default();
    // REQ: API-004 (T56.3, ADR-1142) — a client's own limit is answered as a rate limit with
    // `Retry-After`, not as a page for a browser.
    let client = remote(&auth, &req_ext, &headers);
    // REQ: API-004 (T56.3, ADR-1142) — a proxy missing from `trusted_proxies` makes everyone
    // behind it one client for the sign-in limit: say so in the log and on Settings, Sign-in.
    if let Some(peer) = unlisted_proxy_peer(&auth, &req_ext, &headers)
        && auth.note_unlisted_proxy(peer, now())
    {
        tracing::warn!(
            "proxy headers arrived from {peer}, which isn't in `[api] trusted_proxies`. Add it only if \
             this address is your reverse proxy: any client can send these headers itself. If it is, \
             everyone behind it counts as one client for the limit of 20 sign-ins in progress and for \
             sign-in lockouts (logged at most every 10 minutes)"
        );
    }
    // REQ: API-004 (T56.3, ADR-1142) - a listed proxy that sends client addresses this node can't
    // read (`ip:port`, brackets, a word): everyone behind it counts as one client.
    if forwarded_unusable(&auth, &req_ext, &headers)
        && let Some(peer) = req_ext.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip())
        && auth.note_unreadable_forwarded(peer, now())
    {
        tracing::warn!(
            "the listed proxy {peer} sends client addresses this node can't read (`X-Forwarded-For` \
             entries must be bare IP addresses, without a port or brackets): everyone behind it counts \
             as one client for the limit of 20 sign-ins in progress; fix the proxy's header (logged at \
             most every 10 minutes)"
        );
    }
    match oidc
        .start_for_host(&id, &back, raw_host.as_deref(), &verified_custom, client)
        .await
    {
        Ok(s) => {
            let mut r = to_ui(&s.redirect);
            r.headers_mut().insert(
                header::SET_COOKIE,
                flow_cookie(&s.browser, 600, is_https(&auth, &req_ext, &headers)),
            );
            r
        }
        // A browser that followed the sign-in button lands on the sign-in page with the reason and
        // the wait (a JSON page would be a dead end); anything else gets the 429 with `Retry-After`.
        Err(p) if p.retry_after.is_some() && wants_html(&headers) => login_error(&format!(
            "{} (about {} s)",
            p.detail,
            p.retry_after.unwrap_or(1)
        )),
        Err(p) if p.retry_after.is_some() => p.into_response(),
        Err(p) => login_error(&p.detail),
    }
}

/// OIDC redirect URI.
///
/// The provider returns here with `code` and `state`. Validates both, exchanges the code,
/// verifies the ID token, maps groups to a role (creating the user on first sign-in), sets
/// the session cookie, and redirects to the UI. Failures redirect to `/#/?loginError=...`.
/// Register `<public_url>/api/v1/auth/oidc/{id}/callback` with the provider.
///
/// REQ: API-910 (T43.6) — a `state` that begins with `upd_` is an administrator's fresh sign-in
/// for one update operation: this node never exchanges its code (it has no verifier) and hands the
/// state, the code and the binding cookie's value to the cluster's primary, which checks the
/// sign-in and performs the bound operation; the browser goes to `/#/cluster` with the outcome.
#[utoipa::path(get, path = "/api/v1/auth/oidc/{id}/callback", tag = "auth",
    params(("id" = String, Path, description = "Provider ID"), OidcCallback),
    responses((status = 302, description = "Signed in (to the UI), or back to sign-in with `loginError`; for an update proof, to `/#/cluster?update=done|code|failed`."),
        (status = 202, body = super::hosted::HostedFactorChallenge, description = "Relayed hosted sign-in requires verifying a node-held second factor (`Accept: application/json`)."),
        (status = 403, body = Problem, description = "Hosted sign-in refused (`pending_approval`, `node_factor_required`, or `ct_alert_active` when `Accept: application/json`).")))]
#[allow(clippy::too_many_lines)]
pub(crate) async fn oidc_callback(
    State((auth, backend)): State<(AuthState, crate::Shared)>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    Path(id): Path<String>,
    axum::extract::Query(q): axum::extract::Query<OidcCallback>,
) -> Response {
    if q.state
        .as_deref()
        .is_some_and(|s| s.starts_with(super::oidc::UPDATE_STATE_PREFIX))
    {
        return crate::updates_api::oidc_return(&backend, &auth, &headers, &req_ext, id, q).await;
    }
    let Some(oidc) = auth.oidc() else {
        return login_error("sign-in providers aren't configured");
    };
    if let Some(e) = &q.error {
        let why = q.error_description.as_deref().unwrap_or(e);
        return login_error(&format!("the sign-in provider said: {why}"));
    }
    let (Some(code), Some(state)) = (q.code.as_deref(), q.state.as_deref()) else {
        return login_error("the provider's answer was incomplete");
    };
    let browser = cookie(&headers, HOST_FLOW_COOKIE)
        .or_else(|| cookie(&headers, super::oidc::FLOW_COOKIE))
        .or_else(|| cookie(&headers, crate::legacy::FLOW_COOKIE))
        .map(str::to_owned);
    let raw_host = super::hosted::request_host(&headers).map(str::to_owned);
    let finished = match oidc
        .finish_for_host(&id, code, state, browser.as_deref(), raw_host.as_deref())
        .await
    {
        Ok(v) => v,
        Err(p) => return login_error(&p.detail),
    };
    let ip = remote(&auth, &req_ext, &headers);
    let relay = req_ext.get::<super::RelayContext>().copied();
    let https = is_https(&auth, &req_ext, &headers);
    let made_on_lan = request_is_lan(&auth, &req_ext, &headers);
    let ttl = auth.settings().session_ttl_secs;

    // REQ: API-004, API-016, CLD-902 (T36.6) — hosted provider branch: ignore group claims,
    // check subject-to-role approval table, cap by `max_role`, enforce CT alert and node-held
    // second factor on relayed sign-ins.
    if let Some((issuer, hosted_cfg)) = finished.hosted {
        let who = finished.identity;
        let back = finished.return_to;
        let host_class = finished.host_class;
        let auth2 = Arc::clone(&auth);
        let back_for_blocking = back.clone();
        let outcome = blocking(move || {
            let mut res = auth2.complete_hosted_oidc_callback(
                &issuer,
                &hosted_cfg,
                &who,
                host_class,
                ip,
                relay,
                made_on_lan,
                now(),
            )?;
            if let super::hosted::HostedCallbackOutcome::FactorRequired {
                ref mut challenge, ..
            } = res
            {
                challenge.return_to.clone_from(&back_for_blocking);
                auth2.set_factor_challenge_return_to(&challenge.challenge, &back_for_blocking);
            } else if let super::hosted::HostedCallbackOutcome::Session {
                ref mut return_to, ..
            } = res
            {
                *return_to = back_for_blocking;
            }
            Ok(res)
        })
        .await;
        return match outcome {
            Ok(super::hosted::HostedCallbackOutcome::Session {
                session, return_to, ..
            }) => {
                let mut r = to_ui(&return_to);
                let h = r.headers_mut();
                h.append(header::SET_COOKIE, session_cookie(&session, ttl, https));
                h.append(header::SET_COOKIE, flow_cookie("", 0, https));
                r
            }
            Ok(super::hosted::HostedCallbackOutcome::FactorRequired {
                challenge,
                browser_cookie,
            }) => {
                let fc = factor_cookie(
                    &browser_cookie,
                    super::hosted::FACTOR_CHALLENGE_TTL_SECS,
                    https,
                );
                if wants_json(&headers) {
                    let mut r = (StatusCode::ACCEPTED, Json(challenge)).into_response();
                    let h = r.headers_mut();
                    h.append(header::SET_COOKIE, fc);
                    h.append(header::SET_COOKIE, flow_cookie("", 0, https));
                    r
                } else {
                    let mut r = to_ui(&format!(
                        "/#/?hostedFactor={}&rpId={}&totp={}",
                        percent_encode(&challenge.challenge),
                        percent_encode(&challenge.rp_id),
                        challenge.totp_available
                    ));
                    let h = r.headers_mut();
                    h.append(header::SET_COOKIE, fc);
                    h.append(header::SET_COOKIE, flow_cookie("", 0, https));
                    r
                }
            }
            Err(p) => hosted_problem_response(&headers, p),
        };
    }

    let who = finished.identity;
    let back = finished.return_to;
    let pid = id.clone();
    let issuer = oidc.issuer(&id).unwrap_or_default().to_owned();
    let signed_in = blocking(move || {
        let user = auth.oidc_user_relayed(&oidc, &pid, &who, ip, relay, now())?;
        let sess = auth.start_session_with_meta(
            &user,
            ip,
            now(),
            wrendns_store::state::SessionMeta {
                origin: if relay.is_some() { "relayed" } else { "lan" },
                auth_kind: "oidc",
                host_class: "direct",
                node_factor_verified: false,
                made_on_lan,
                hosted_subject: None,
            },
        )?;
        auth.state()
            .set_session_provider(&crypto::secret_hash(&sess.cookie), &pid, &issuer)
            .map_err(db)?;
        Ok(sess)
    })
    .await;
    match signed_in {
        Ok(sess) => {
            let mut r = to_ui(&back);
            let h = r.headers_mut();
            h.append(header::SET_COOKIE, session_cookie(&sess, ttl, https));
            h.append(header::SET_COOKIE, flow_cookie("", 0, https));
            r
        }
        Err(p) => login_error(&p.detail),
    }
}

/// Who am I.
///
/// The signed-in user: role (capped by a token's scope), two-factor state, unused recovery
/// codes, and how this request authenticated.
#[utoipa::path(get, path = "/api/v1/auth/me", tag = "auth", responses((status = 200, body = Me, description = "The result.")))]
pub(crate) async fn get_me(
    State(auth): State<AuthState>,
    req_ext: axum::http::Extensions,
) -> Result<Json<Me>, Problem> {
    let p = principal(&req_ext)?;
    blocking(move || {
        let u = auth.active_user(p.user_id)?;
        me(&auth, &u, Some(&p)).map(Json)
    })
    .await
}

/// Change my password.
///
/// Needs the current password. Ends every other session of this user. Needs a signed-in session: API tokens and Basic credentials get 403.
#[utoipa::path(post, path = "/api/v1/auth/password", tag = "auth", request_body = PasswordChange,
    responses((status = 204, description = "Changed."), (status = 401, body = Problem, description = "Not signed in, or the credentials are wrong.")))]
pub(crate) async fn change_password(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    b: Result<Json<PasswordChange>, JsonRejection>,
) -> Result<StatusCode, Problem> {
    refuse_relayed(&req_ext, "changing a password")?;
    // REQ: CLU-003 (T9.1) — on a replica, identities come from the primary.
    auth.identity_writable()?;
    let r = body(b)?;
    let p = principal(&req_ext)?;
    Auth::require_session(&p)?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        super::valid_password(&r.new_password)?;
        let u = auth.active_user(p.user_id)?;
        auth.check_own_password(&u, &r.current_password, now())
            .map_err(|e| match e.code {
                Code::Unauthorized => {
                    Problem::new(Code::Unauthorized, "the current password is wrong")
                }
                _ => e,
            })?;
        let hash = crypto::hash_password(&r.new_password).map_err(Problem::internal)?;
        let keep = match &p.via {
            Via::Session { id_hash, .. } => Some(id_hash.as_slice()),
            _ => None,
        };
        // REQ: CLU-003, API-003 — one step, and only over the password that was checked above.
        let done = auth
            .state()
            .change_password(u.id, Some(&u.password_hash), &hash, now(), keep)
            .map_err(db)?
            .ok_or_else(|| {
                Problem::new(
                    Code::Conflict,
                    "this account's password was changed or the account was disabled in the meantime; nothing was changed",
                )
                .hint("Sign in again with the new password, or ask an admin.")
            })?;
        auth.record_ended_sessions(&done.ended, now(), "password_changed");
        auth.forget_basic(u.id);
        // REQ: CLU-003 — made on another node: that node keeps the caller signed in there.
        if let Some(standin) = keep {
            auth.note_forwarded_password(standin, &hash, &done);
        }
        auth.record(
            &auth.actor(&p, ip, why),
            "user.password",
            &u.username,
            &serde_json::json!({ "by": "self" }),
        );
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// Start two-factor enrollment.
///
/// Returns a new TOTP secret (base32 and an `otpauth://` URL for a QR code). Nothing is
/// enforced until POST /auth/totp/enable confirms a code from the app. Needs a signed-in session: API tokens and Basic credentials get 403.
#[utoipa::path(post, path = "/api/v1/auth/totp/setup", tag = "auth",
    responses((status = 200, body = TotpSetup, description = "The result."), (status = 409, body = Problem, description = "Conflicts with the current state: problem+json says what to change.")))]
pub(crate) async fn totp_setup(
    State(auth): State<AuthState>,
    req_ext: axum::http::Extensions,
) -> Result<Json<TotpSetup>, Problem> {
    refuse_relayed(&req_ext, "enrolling two-factor authentication")?;
    // REQ: CLU-003 (T9.1) — on a replica, identities come from the primary.
    auth.identity_writable()?;
    let p = principal(&req_ext)?;
    Auth::require_session(&p)?;
    blocking(move || {
        let u = auth.active_user(p.user_id)?;
        if u.totp_enabled {
            return Err(
                Problem::new(Code::Conflict, "two-factor sign-in is already on")
                    .hint("Turn it off first (POST /auth/totp/disable) to enroll a new device."),
            );
        }
        let secret = crypto::new_totp_secret();
        auth.state()
            .set_totp(u.id, Some(&secret), false, now())
            .map_err(db)?;
        Ok(Json(TotpSetup {
            secret_base32: crypto::base32(&secret),
            otpauth_url: crypto::otpauth_url(ISSUER, &u.username, &secret),
        }))
    })
    .await
}

/// Turn on two-factor sign-in.
///
/// Confirms a current code from the app enrolled with POST /auth/totp/setup, turns
/// enforcement on, and returns ten single-use recovery codes (shown only now). Needs a signed-in session: API tokens and Basic credentials get 403.
#[utoipa::path(post, path = "/api/v1/auth/totp/enable", tag = "auth", request_body = TotpCode,
    responses((status = 200, body = RecoveryCodes, description = "The result."), (status = 401, body = Problem, description = "Not signed in, or the credentials are wrong.")))]
pub(crate) async fn totp_enable(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    b: Result<Json<TotpCode>, JsonRejection>,
) -> Result<Json<RecoveryCodes>, Problem> {
    refuse_relayed(&req_ext, "enrolling two-factor authentication")?;
    // REQ: CLU-003 (T9.1) — on a replica, identities come from the primary.
    auth.identity_writable()?;
    let r = body(b)?;
    let p = principal(&req_ext)?;
    Auth::require_session(&p)?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        let u = auth.active_user(p.user_id)?;
        let Some(secret) = u.totp_secret.as_deref().filter(|_| !u.totp_enabled) else {
            return Err(Problem::new(Code::Conflict, "no enrollment in progress")
                .hint("Call POST /auth/totp/setup first."));
        };
        let Some(step) = crypto::totp_step(secret, &r.code, now()) else {
            return Err(Problem::new(Code::Unauthorized, "that code doesn't match")
                .hint("Check the device clock; codes change every 30 seconds."));
        };
        auth.state()
            .set_totp(u.id, Some(secret), true, now())
            .map_err(db)?;
        auth.state().advance_totp_step(u.id, step).map_err(db)?;
        let (codes, hashes) = crypto::recovery_codes();
        auth.state().set_recovery_codes(u.id, &hashes).map_err(db)?;
        auth.forget_basic(u.id);
        auth.record(
            &auth.actor(&p, ip, why),
            "user.totp.enable",
            &u.username,
            &serde_json::json!({}),
        );
        Ok(Json(RecoveryCodes { codes }))
    })
    .await
}

/// Turn off two-factor sign-in.
///
/// Needs the current password. Removes the TOTP secret and the unused recovery codes. Needs a signed-in session: API tokens and Basic credentials get 403.
#[utoipa::path(post, path = "/api/v1/auth/totp/disable", tag = "auth", request_body = PasswordConfirm,
    responses((status = 204, description = "Off."), (status = 401, body = Problem, description = "Not signed in, or the credentials are wrong.")))]
pub(crate) async fn totp_disable(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    b: Result<Json<PasswordConfirm>, JsonRejection>,
) -> Result<StatusCode, Problem> {
    refuse_relayed(&req_ext, "disabling two-factor authentication")?;
    // REQ: CLU-003 (T9.1) — on a replica, identities come from the primary.
    auth.identity_writable()?;
    let r = body(b)?;
    let p = principal(&req_ext)?;
    Auth::require_session(&p)?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        let u = auth.active_user(p.user_id)?;
        auth.check_own_password(&u, &r.password, now())?;
        auth.state()
            .set_totp(u.id, None, false, now())
            .map_err(db)?;
        auth.state().set_recovery_codes(u.id, &[]).map_err(db)?;
        auth.record(
            &auth.actor(&p, ip, why),
            "user.totp.disable",
            &u.username,
            &serde_json::json!({ "by": "self" }),
        );
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// My API tokens.
///
/// Name, scope, expiry, and last use. The secrets themselves are never shown again.
#[utoipa::path(get, path = "/api/v1/tokens", tag = "auth",
    responses((status = 200, body = Listed<TokenInfo>, description = "The result.")))]
pub(crate) async fn list_tokens(
    State(auth): State<AuthState>,
    req_ext: axum::http::Extensions,
) -> Result<Json<Listed<TokenInfo>>, Problem> {
    let p = principal(&req_ext)?;
    blocking(move || {
        let items = auth.state().tokens_for(p.user_id).map_err(db)?;
        // REQ: OBS-035 (T14.13) — display tokens are listed under Wall displays.
        Ok(Json(Listed {
            items: items
                .iter()
                .filter(|t| !t.is_display())
                .map(token_info)
                .collect(),
        }))
    })
    .await
}

/// Create an API token.
///
/// For scripts, dashboards, and agents: send as `Authorization: Bearer <token>`. `scope`
/// `read` acts as viewer, `write` as operator, `admin` as admin, never above the owner's role.
/// The token is shown only in this response. Needs a signed-in session: API tokens and Basic credentials get 403.
#[utoipa::path(post, path = "/api/v1/tokens", tag = "auth", request_body = CreateToken,
    responses((status = 201, body = NewToken, description = "Created."), (status = 403, body = Problem, description = "Signed in, but not allowed to do this (role, token scope, or agent restriction).")))]
#[allow(clippy::too_many_lines)]
pub(crate) async fn create_token(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    b: Result<Json<CreateToken>, JsonRejection>,
) -> Result<(StatusCode, Json<NewToken>), Problem> {
    refuse_relayed(&req_ext, "managing API tokens")?;
    // REQ: CLU-003 (T9.1) — on a replica, identities come from the primary.
    auth.identity_writable()?;
    let r = body(b)?;
    let p = principal(&req_ext)?;
    if p.agent.is_some() {
        return Err(Problem::new(Code::Forbidden, "agents can't create tokens"));
    }
    Auth::require_session(&p)?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        let name = r.name.trim();
        if name.is_empty() || name.len() > 64 {
            return Err(Problem::invalid("`name`: 1-64 characters"));
        }
        let kind = r.kind.unwrap_or_default();
        let agent = agent_scopes(&r, kind, &p)?;
        let backup_read = r.backup_read.unwrap_or(false);
        let scope = match &agent {
            Some((_, Role::Admin)) => Scope::Admin,
            Some((_, Role::Operator)) => Scope::Write,
            Some(_) => Scope::Read,
            None => r.scope.unwrap_or(Scope::Read),
        };
        // REQ: API-003, API-007 (T56.3, ADR-1142) — `backup:read` is for an `admin` user token that
        // a built-in admin grants from a session (`require_session` above): never an agent token,
        // a companion or a lesser scope.
        if backup_read
            && (agent.is_some()
                || !matches!(scope, Scope::Admin)
                || p.is_custom_role
                || p.role != Role::Admin)
        {
            return Err(Problem::new(
                Code::Forbidden,
                "`backupRead` is for a user token with scope `admin`, made by an admin",
            )
            .hint("Agent tokens and companions never download backups; use `wrendns backup create` on the node."));
        }
        let stored_scope = if backup_read {
            format!("{} {}", scope.as_str(), super::BACKUP_READ_SCOPE)
        } else {
            scope.as_str().to_owned()
        };
        if !p.is_custom_role {
            if scope.role() > p.role {
                return Err(Problem::new(
                    Code::Forbidden,
                    format!(
                        "a `{}` token needs at least the {} role",
                        scope.as_str(),
                        scope.role().as_str()
                    ),
                ));
            }
        } else if agent.is_none() {
            // REQ: API-004 (T36.3 AC 3) — custom-role user tokens: `admin` requires built-in
            // admin; `write` requires >= 1 write verb; `read` is allowed for any user.
            match scope {
                Scope::Admin => {
                    return Err(Problem::new(
                        Code::Forbidden,
                        "an `admin` token requires the built-in admin role",
                    ));
                }
                Scope::Write if !p.permissions.has_any_write() => {
                    return Err(Problem::new(
                        Code::Forbidden,
                        format!(
                            "a `write` token requires a role with at least one create, update, or remove permission; `{}` is read-only",
                            p.role_name
                        ),
                    ));
                }
                Scope::Read | Scope::Write => {}
            }
        }
        let (id, secret) = (crypto::random_id(), crypto::random_secret());
        let now = now();
        let expires = r
            .expires_in_days
            .map(|d| now.saturating_add(u64::from(d) * 86_400));
        auth.state()
            .create_token(
                &id,
                p.user_id,
                name,
                &crypto::secret_hash(&secret),
                &stored_scope,
                expires,
                now,
            )
            .map_err(db)?;
        if let Some((scopes, _)) = &agent {
            let list: Vec<&str> = scopes.iter().map(String::as_str).collect();
            // T10.7 — never leave a half-made token behind (its secret is never shown).
            if let Err(e) = auth.state().set_token_agent(
                &id,
                &list.join(" "),
                r.group.as_deref(),
                r.rate_per_minute,
            ) {
                let _ = auth.state().delete_token(&id, p.user_id);
                return Err(db(e));
            }
        }
        let t = auth
            .state()
            .token(&id)
            .map_err(db)?
            .ok_or_else(|| Problem::internal("token vanished"))?;
        auth.record(
            &auth.actor(&p, ip, why),
            "token.create",
            &id,
            &serde_json::json!({
                "name": name, "kind": if agent.is_some() { "agent" } else { "user" },
                "scope": scope.as_str(), "scopes": agent.as_ref().map(|(s, _)| s),
                "backupRead": backup_read,
                "group": r.group, "owner": p.username, "expiresUnixSeconds": expires
            }),
        );
        Ok((
            StatusCode::CREATED,
            Json(NewToken {
                token: format!("tt_{id}_{secret}"),
                info: token_info(&t),
            }),
        ))
    })
    .await
}

/// REQ: AGT-004, API-004 (T36.3 AC 3) — an agent token's scopes (read-only by default) and the
/// role they need, checked against the creator's role (or custom-role permissions); `None` for
/// user tokens.
#[allow(clippy::too_many_lines)]
fn agent_scopes(
    r: &CreateToken,
    kind: TokenKind,
    creator: &Principal,
) -> Result<Option<(std::collections::BTreeSet<String>, Role)>, Problem> {
    if kind != TokenKind::Agent {
        if !r.scopes.is_empty() || r.group.is_some() || r.rate_per_minute.is_some() {
            return Err(Problem::invalid(
                "`scopes`, `group`, and `ratePerMinute` are for agent tokens",
            )
            .hint("Send \"kind\": \"agent\"."));
        }
        return Ok(None);
    }
    let defaulted = r.scopes.is_empty();
    let wanted: Vec<String> = if defaulted {
        super::agent::DEFAULT_SCOPES
            .iter()
            .map(|s| (*s).to_owned())
            .collect()
    } else {
        r.scopes.clone()
    };
    let mut scopes = super::agent::parse_scopes(&wanted)?;
    let needs = super::agent::implied_role(&scopes);
    if creator.is_custom_role {
        for s in &scopes {
            if super::agent::is_admin_only_scope(s) {
                return Err(Problem::new(
                    Code::Forbidden,
                    format!(
                        "scope `{s}` requires the built-in admin role; you have custom role `{}`",
                        creator.role_name
                    ),
                ));
            }
            if let Some((_, cap_role)) = super::agent::parse_companion_scope(s)
                && creator
                    .permissions
                    .highest_contained_preset(false)
                    .is_none_or(|contained| contained < cap_role)
            {
                return Err(Problem::new(
                    Code::Forbidden,
                    format!(
                        "scope `{s}` requires a role containing `{}`; custom role `{}` does not",
                        cap_role.as_str(),
                        creator.role_name
                    ),
                ));
            }
        }
        if defaulted {
            scopes.retain(|s| {
                !super::agent::scope_permissions(s)
                    .intersect(&creator.permissions)
                    .is_empty()
            });
            if scopes.is_empty() {
                return Err(Problem::new(
                    Code::Forbidden,
                    format!(
                        "custom role `{}` has no permissions matching the default agent scopes",
                        creator.role_name
                    ),
                )
                .hint("Pass explicit `scopes` matching permissions granted to your role."));
            }
        } else {
            for s in &scopes {
                if super::agent::scope_permissions(s)
                    .intersect(&creator.permissions)
                    .is_empty()
                {
                    return Err(Problem::new(
                        Code::Forbidden,
                        format!(
                            "custom role `{}` holds no permissions covered by scope `{s}`",
                            creator.role_name
                        ),
                    ));
                }
            }
        }
    } else if needs > creator.role {
        return Err(Problem::new(
            Code::Forbidden,
            format!(
                "these scopes need the {} role; you have {}",
                needs.as_str(),
                creator.role.as_str()
            ),
        ));
    }
    if let Some(g) = &r.group
        && (g.trim().is_empty() || g.len() > 64)
    {
        return Err(Problem::invalid("`group`: 1-64 characters"));
    }
    if r.rate_per_minute == Some(0) {
        return Err(Problem::invalid("`ratePerMinute`: at least 1"));
    }
    let stored_role = if creator.is_custom_role {
        if super::agent::implied_role(&scopes) >= Role::Operator
            && creator.permissions.has_any_write()
        {
            Role::Operator
        } else {
            Role::Viewer
        }
    } else {
        needs
    };
    Ok(Some((scopes, stored_role)))
}

/// Revoke one of my API tokens.
///
/// By the `id` from GET /tokens. Takes effect immediately; other tokens are unaffected. Needs a signed-in session: API tokens and Basic credentials get 403.
#[utoipa::path(delete, path = "/api/v1/tokens/{id}", tag = "auth",
    params(("id" = String, Path, description = "Token ID")),
    responses((status = 204, description = "Revoked."), (status = 404, body = Problem, description = "Not found.")))]
pub(crate) async fn delete_token(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    Path(id): Path<String>,
) -> Result<StatusCode, Problem> {
    refuse_relayed(&req_ext, "managing API tokens")?;
    // REQ: CLU-003 (T9.1) — on a replica, identities come from the primary.
    auth.identity_writable()?;
    let p = principal(&req_ext)?;
    Auth::require_session(&p)?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        let who = auth.actor(&p, ip, why);
        let name = auth.state().token(&id).map_err(db)?.map(|t| t.name);
        if auth.state().delete_token(&id, p.user_id).map_err(db)? {
            auth.record(
                &who,
                "token.revoke",
                &id,
                &serde_json::json!({ "name": name, "owner": p.username }),
            );
            Ok(StatusCode::NO_CONTENT)
        } else {
            Err(Problem::not_found(format!("you have no token `{id}`")))
        }
    })
    .await
}

/// A user's API tokens (admin).
///
/// Name, kind, scope, expiry, and last use of each of the user's tokens, so an admin can find a
/// leaked one without disabling its owner. The secrets are never shown.
#[utoipa::path(get, path = "/api/v1/users/{id}/tokens", tag = "auth",
    params(("id" = i64, Path, description = "User ID")),
    responses((status = 200, body = Listed<TokenInfo>, description = "The result."),
        (status = 403, body = Problem, description = "Signed in, but not allowed to do this (role, token scope, or agent restriction)."),
        (status = 404, body = Problem, description = "Not found.")))]
pub(crate) async fn user_tokens(
    State(auth): State<AuthState>,
    Path(id): Path<i64>,
) -> Result<Json<Listed<TokenInfo>>, Problem> {
    blocking(move || {
        if auth.state().user(id).map_err(db)?.is_none() {
            return Err(Problem::not_found(format!("no user {id}")));
        }
        let items = auth.state().tokens_for(id).map_err(db)?;
        Ok(Json(Listed {
            items: items.iter().map(token_info).collect(),
        }))
    })
    .await
}

/// Revoke a user's API token (admin).
///
/// REQ: API-003, API-006 (review 06-06) — stops a leaked token at once without touching the
/// owner's other tokens or sessions. Audited as `token.revoke` with the owner.
#[utoipa::path(delete, path = "/api/v1/users/{id}/tokens/{tokenId}", tag = "auth",
    params(("id" = i64, Path, description = "User ID"), ("tokenId" = String, Path, description = "Token ID")),
    responses((status = 204, description = "Revoked."),
        (status = 403, body = Problem, description = "Signed in, but not allowed to do this (role, token scope, or agent restriction)."),
        (status = 404, body = Problem, description = "Not found.")))]
pub(crate) async fn revoke_user_token(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    Path((id, token)): Path<(i64, String)>,
) -> Result<StatusCode, Problem> {
    refuse_relayed(&req_ext, "managing API tokens")?;
    // REQ: CLU-003 (T9.1) — on a replica, identities come from the primary.
    auth.identity_writable()?;
    let p = principal(&req_ext)?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        let who = auth.actor(&p, ip, why);
        let Some(owner) = auth.state().user(id).map_err(db)? else {
            return Err(Problem::not_found(format!("no user {id}")));
        };
        let name = auth.state().token(&token).map_err(db)?.map(|t| t.name);
        if auth.state().delete_token(&token, id).map_err(db)? {
            auth.record(
                &who,
                "token.revoke",
                &token,
                &serde_json::json!({ "name": name, "owner": owner.username }),
            );
            Ok(StatusCode::NO_CONTENT)
        } else {
            Err(Problem::not_found(format!(
                "{} has no token `{token}`",
                owner.username
            )))
        }
    })
    .await
}

/// Users (admin).
///
/// Every user with role, status, and two-factor state.
#[utoipa::path(get, path = "/api/v1/users", tag = "auth",
    responses((status = 200, body = Listed<UserInfo>, description = "The result."), (status = 403, body = Problem, description = "Signed in, but not allowed to do this (role, token scope, or agent restriction).")))]
pub(crate) async fn list_users(
    State(auth): State<AuthState>,
) -> Result<Json<Listed<UserInfo>>, Problem> {
    blocking(move || {
        Ok(Json(Listed {
            items: auth
                .state()
                .users()
                .map_err(db)?
                .iter()
                .map(user_info)
                .collect(),
        }))
    })
    .await
}

/// Add a user (admin).
///
/// `role` is `viewer`, `operator`, `admin`, or an existing custom role name. The password needs at least 10 characters.
/// Needs a signed-in session: API tokens and Basic credentials get 403.
#[utoipa::path(post, path = "/api/v1/users", tag = "auth", request_body = CreateUser,
    responses((status = 201, body = UserInfo, description = "Created."), (status = 409, body = Problem, description = "Conflicts with the current state: problem+json says what to change.")))]
pub(crate) async fn create_user(
    State((backend, auth)): State<(crate::Shared, AuthState)>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    b: Result<Json<CreateUser>, JsonRejection>,
) -> Result<(StatusCode, Json<UserInfo>), Problem> {
    refuse_relayed(&req_ext, "managing users")?;
    // REQ: CLU-003 (T9.1) — on a replica, identities come from the primary.
    auth.identity_writable()?;
    let r = body(b)?;
    let p = principal(&req_ext)?;
    // REQ: API-003 (T56.3, ADR-1142; upstream ADR-254) — adding a user comes from a signed-in session.
    Auth::require_session(&p)?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        let (role_name, is_custom) = auth.validate_role_name(&r.role)?;
        if is_custom {
            backend.check_custom_roles_gate()?;
        }
        let u = auth.create_user_with_role(
            &r.username,
            &r.password,
            &role_name,
            r.allow_basic_api.unwrap_or(false),
            now(),
        )?;
        auth.record(
            &auth.actor(&p, ip, why),
            "user.create",
            &u.username,
            &serde_json::json!({ "role": u.role, "allowBasicApi": u.allow_basic_api }),
        );
        Ok((StatusCode::CREATED, Json(user_info(&u))))
    })
    .await
}

/// Change a user (admin).
///
/// Role, disabled, HTTP Basic opt-in, a new password (ends their sessions), or a TOTP reset.
/// The last enabled admin can't be demoted or disabled.
/// Needs a signed-in session: API tokens and Basic credentials get 403.
#[utoipa::path(patch, path = "/api/v1/users/{id}", tag = "auth", request_body = UpdateUser,
    params(("id" = i64, Path, description = "User ID")),
    responses((status = 200, body = UserInfo, description = "The result."), (status = 404, body = Problem, description = "Not found."), (status = 409, body = Problem, description = "Conflicts with the current state: problem+json says what to change.")))]
pub(crate) async fn update_user(
    State((backend, auth)): State<(crate::Shared, AuthState)>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    Path(id): Path<i64>,
    b: Result<Json<UpdateUser>, JsonRejection>,
) -> Result<Json<UserInfo>, Problem> {
    refuse_relayed(&req_ext, "managing users")?;
    // REQ: CLU-003 (T9.1) — on a replica, identities come from the primary.
    auth.identity_writable()?;
    let r = body(b)?;
    let p = principal(&req_ext)?;
    // REQ: API-003 (T56.3, ADR-1142) — changing a user (role, password, two-factor reset) comes
    // from a signed-in session.
    Auth::require_session(&p)?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        let st = auth.state();
        let u = st
            .user(id)
            .map_err(db)?
            .ok_or_else(|| Problem::not_found(format!("no user {id}")))?;
        let new_role = match r.role.as_deref() {
            Some(role_str) => {
                let (canonical, is_custom) = auth.validate_role_name(role_str)?;
                if is_custom {
                    backend.check_custom_roles_gate()?;
                }
                Some(canonical)
            }
            None => None,
        };
        let was_admin = u.role == "admin" && !u.disabled;
        let stays_admin = new_role
            .as_deref()
            .map_or(u.role == "admin", |x| x == "admin")
            && !r.disabled.unwrap_or(u.disabled);
        if was_admin && !stays_admin && st.admin_count().map_err(db)? <= 1 {
            return Err(Problem::new(Code::Conflict, "this is the last admin")
                .hint("Make another user an admin first."));
        }
        let ts = now();
        if let Some(pw) = &r.password {
            super::valid_password(pw)?;
            let hash = crypto::hash_password(pw).map_err(Problem::internal)?;
            let done = st
                .change_password(id, None, &hash, ts, None)
                .map_err(db)?
                .ok_or_else(|| Problem::not_found(format!("no user {id}")))?;
            auth.record_ended_sessions(&done.ended, ts, "password_changed");
        }
        if r.reset_totp == Some(true) {
            st.set_totp(id, None, false, ts).map_err(db)?;
            st.set_recovery_codes(id, &[]).map_err(db)?;
        }
        st.update_user(id, new_role.as_deref(), r.disabled, r.allow_basic_api)
            .map_err(db)?;
        if r.disabled == Some(true) {
            let ended = st.user_session_hashes(id, None).unwrap_or_default();
            st.delete_user_sessions(id, None).map_err(db)?;
            auth.record_ended_sessions(&ended, ts, "user_disabled");
        }
        auth.forget_basic(id);
        let after = st
            .user(id)
            .map_err(db)?
            .ok_or_else(|| Problem::not_found(format!("no user {id}")))?;
        // REQ: API-906 (T31.21, §7.14.6) — a role change ends companion sessions for this user's
        // live node sessions even though the node sessions themselves may continue.
        if after.role != u.role {
            let active = st.user_session_hashes(id, None).unwrap_or_default();
            auth.record_ended_sessions(&active, ts, "role_changed");
        }
        // What changed, as {field: {from, to}} (passwords and secrets only as "changed").
        let mut changes = serde_json::Map::new();
        let mut diff = |k: &str, a: serde_json::Value, b: serde_json::Value| {
            if a != b {
                changes.insert(k.to_owned(), serde_json::json!({ "from": a, "to": b }));
            }
        };
        diff("role", u.role.clone().into(), after.role.clone().into());
        diff("disabled", u.disabled.into(), after.disabled.into());
        diff(
            "allowBasicApi",
            u.allow_basic_api.into(),
            after.allow_basic_api.into(),
        );
        if r.password.is_some() {
            changes.insert("password".into(), "changed".into());
        }
        if r.reset_totp == Some(true) && u.totp_enabled {
            changes.insert("totp".into(), "reset".into());
        }
        if !changes.is_empty() {
            auth.record(
                &auth.actor(&p, ip, why),
                "user.update",
                &after.username,
                &changes.into(),
            );
        }
        Ok(Json(user_info(&after)))
    })
    .await
}

/// Delete a user (admin).
///
/// Also deletes their sessions and tokens. The last enabled admin can't be deleted.
/// Needs a signed-in session: API tokens and Basic credentials get 403.
#[utoipa::path(delete, path = "/api/v1/users/{id}", tag = "auth",
    params(("id" = i64, Path, description = "User ID")),
    responses((status = 204, description = "Deleted."), (status = 404, body = Problem, description = "Not found."), (status = 409, body = Problem, description = "Conflicts with the current state: problem+json says what to change.")))]
pub(crate) async fn delete_user(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    Path(id): Path<i64>,
) -> Result<StatusCode, Problem> {
    refuse_relayed(&req_ext, "managing users")?;
    // REQ: CLU-003 (T9.1) — on a replica, identities come from the primary.
    auth.identity_writable()?;
    let p = principal(&req_ext)?;
    // REQ: API-003 (T56.3, ADR-1142) — removing a user comes from a signed-in session.
    Auth::require_session(&p)?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        let st = auth.state();
        let u = st
            .user(id)
            .map_err(db)?
            .ok_or_else(|| Problem::not_found(format!("no user {id}")))?;
        if u.role == "admin" && !u.disabled && st.admin_count().map_err(db)? <= 1 {
            return Err(Problem::new(Code::Conflict, "this is the last admin")
                .hint("Make another user an admin first."));
        }
        let ended = st.user_session_hashes(id, None).unwrap_or_default();
        st.delete_user(id).map_err(db)?;
        auth.record_ended_sessions(&ended, now(), "user_deleted");
        auth.forget_basic(id);
        auth.record(
            &auth.actor(&p, ip, why),
            "user.delete",
            &u.username,
            &serde_json::json!({ "role": u.role }),
        );
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

#[cfg(test)]
mod group_tests {
    // REQ: AGT-004 — the restricted group replaces whatever `group` was asked for.
    #[test]
    fn agt_004_group_is_forced_into_the_query() {
        let u: axum::http::Uri = "/api/v1/queries?group=adults&limit=5".parse().unwrap();
        let out = super::with_group(&u, "kids room").unwrap();
        assert_eq!(out.to_string(), "/api/v1/queries?limit=5&group=kids%20room");
        let bare: axum::http::Uri = "/api/v1/stats/top".parse().unwrap();
        assert_eq!(
            super::with_group(&bare, "kids").unwrap().to_string(),
            "/api/v1/stats/top?group=kids"
        );
    }
}

#[cfg(test)]
mod api_004_proxy_tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use axum::extract::ConnectInfo;
    use axum::http::{Extensions, HeaderMap, HeaderValue};
    use wrendns_store::state::State;

    use super::{
        OnBehalfOf, break_glass_proxied, forwarded_unusable, remote, request_is_lan,
        unlisted_proxy_peer,
    };
    use crate::auth::{Auth, Settings};

    fn auth(s: Settings) -> Auth {
        Auth::new(std::sync::Arc::new(State::in_memory().unwrap()), s)
    }

    fn ext(peer: [u8; 4]) -> Extensions {
        let mut e = Extensions::new();
        e.insert(ConnectInfo(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(peer)),
            5000,
        )));
        e
    }

    fn xff(value: &'static str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", HeaderValue::from_static(value));
        h
    }

    fn loopback_default(trusted: Vec<(IpAddr, u8)>) -> Auth {
        auth(Settings {
            disable_local_login: true,
            admin_networks: vec![(IpAddr::V4(Ipv4Addr::LOCALHOST), 8)],
            break_glass_default: true,
            trusted_proxies: trusted,
            ..Settings::default()
        })
    }

    // REQ: API-004 (ADR-944) - a same-host proxy that is not in `trusted_proxies` makes its
    // clients look like loopback; the loopback default must not then admit them.
    #[test]
    fn api_004_proxied_client_is_not_break_glass() {
        let a = loopback_default(Vec::new());
        assert!(break_glass_proxied(
            &a,
            &ext([127, 0, 0, 1]),
            &xff("203.0.113.9")
        ));
        // Without a forwarding header the loopback peer is the admin on the host.
        assert!(!break_glass_proxied(
            &a,
            &ext([127, 0, 0, 1]),
            &HeaderMap::new()
        ));
    }

    // REQ: API-004 (ADR-944) - a trusted proxy names the real client, which is then checked.
    #[test]
    fn api_004_trusted_proxy_names_the_client() {
        let a = loopback_default(vec![(IpAddr::V4(Ipv4Addr::LOCALHOST), 32)]);
        let h = xff("203.0.113.9");
        let e = ext([127, 0, 0, 1]);
        assert_eq!(
            remote(&a, &e, &h),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))
        );
        assert!(!break_glass_proxied(&a, &e, &h));
    }

    fn forwarded(lines: &[&[u8]]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for l in lines {
            h.append("x-forwarded-for", HeaderValue::from_bytes(l).unwrap());
        }
        h
    }

    fn proxies() -> Auth {
        auth(Settings {
            trusted_proxies: vec![
                (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 32),
                (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 32),
            ],
            ..Settings::default()
        })
    }

    // REQ: API-004 (T56.3, ADR-1142; upstream b826d811e) - the walk from the right stops at the
    // first entry that is not a bare address, and the client is then the shared unusable-client
    // address (upstream used the peer; a listed proxy's own address would be loopback or LAN); it never goes on
    // to an entry further left, which the client wrote.
    #[test]
    fn api_004_xff_unparsable_entry_is_not_skipped() {
        let a = proxies();
        let peer = super::UNUSABLE_FORWARDED_CLIENT;
        let mut wrong = Vec::new();
        for (lines, what) in [
            (
                &[&b"172.16.1.5, 203.0.113.9:4711"[..]][..],
                "an address and a port",
            ),
            (
                &[&b"172.16.1.5, [2001:db8::1]"[..]][..],
                "a bracketed IPv6 address",
            ),
            (&[&b"172.16.1.5, unknown"[..]][..], "a token"),
            (
                &[&b"172.16.1.5, 203.0.113.9:4711, 10.0.0.2"[..]][..],
                "behind a listed proxy",
            ),
            (&[&b"172.16.1.5, , 10.0.0.2"[..]][..], "an empty entry"),
            (&[&b"172.16.1.5,"[..]][..], "an empty last entry"),
            (
                &[&b"172.16.1.5"[..], &b"203.0.113.9:4711"[..]][..],
                "on the last field line",
            ),
            (
                &[&b"172.16.1.5"[..], &b"\xfe"[..]][..],
                "a last line that is not text",
            ),
            (
                &[&b"172.16.1.5, \xfe, 10.0.0.2"[..]][..],
                "an entry that is not text",
            ),
            (
                &[&b"172.16.1.5, 10.0.0.2:80"[..]][..],
                "a listed proxy with a port",
            ),
            (&[&b"172.16.1.5, fe80::1%eth0"[..]][..], "a zone id"),
            (&[&b"172.16.1.5, 010.0.0.2"[..]][..], "leading zeros"),
        ] {
            let got = remote(&a, &ext([10, 0, 0, 1]), &forwarded(lines));
            if got != peer {
                wrong.push(format!("{what}: gave {got}"));
            }
        }
        assert!(
            wrong.is_empty(),
            "the unusable-client address every time (never the proxy):\n{}",
            wrong.join("\n")
        );
    }

    // REQ: API-004 (T56.3, ADR-1142) - what a well-formed header answered before, it still
    // answers, and bytes left of the deciding entry never matter.
    #[test]
    fn api_004_xff_well_formed_headers_keep_their_answers() {
        let a = proxies();
        for (lines, want) in [
            (&[&b"172.16.1.5"[..]][..], "172.16.1.5"),
            (&[&b"172.16.1.5, 10.0.0.2"[..]][..], "172.16.1.5"),
            (
                &[&b"127.0.0.1, 172.16.1.5, 10.0.0.2, 10.0.0.1"[..]][..],
                "172.16.1.5",
            ),
            (&[&b"10.0.0.2, 10.0.0.1"[..]][..], "10.0.0.1"),
            (&[&b"  172.16.1.5  ,\t10.0.0.2 "[..]][..], "172.16.1.5"),
            (&[&b"172.16.1.5"[..], &b"10.0.0.2"[..]][..], "172.16.1.5"),
            (&[&b"172.16.1.5, ::ffff:10.0.0.2"[..]][..], "172.16.1.5"),
            (
                &[&b"unknown, 203.0.113.9:1, 172.16.1.5"[..]][..],
                "172.16.1.5",
            ),
            (&[&b"\xfe, 203.0.113.9"[..]][..], "203.0.113.9"),
            (&[&b"\xfe"[..], &b"203.0.113.9"[..]][..], "203.0.113.9"),
        ] {
            let got = remote(&a, &ext([10, 0, 0, 1]), &forwarded(lines));
            assert_eq!(got, want.parse::<IpAddr>().unwrap(), "{lines:?}");
        }
        // No header, or an empty one: the peer.
        assert_eq!(
            remote(&a, &ext([10, 0, 0, 1]), &HeaderMap::new()),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
        );
        // A peer that is not a listed proxy is never read past.
        assert_eq!(
            remote(&a, &ext([192, 168, 1, 50]), &forwarded(&[b"127.0.0.1"])),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))
        );
    }

    // REQ: API-004 (T56.3, ADR-1142; ADR-944) - a LISTED same-host proxy that sends an unusable
    // entry: the request is treated as proxied (break-glass refuses it, the sign-in limit counts
    // it), not as the proxy's own loopback address. A listed proxy with a usable entry, with no
    // header, or with only listed proxies in it is unchanged.
    #[test]
    fn api_004_xff_bad_entry_from_a_listed_loopback_proxy_is_proxied() {
        let a = loopback_default(vec![(IpAddr::V4(Ipv4Addr::LOCALHOST), 32)]);
        let e = ext([127, 0, 0, 1]);
        let bad = forwarded(&[b"203.0.113.9:4711"]);
        // The client is one shared address that is not the proxy's (not loopback, not the LAN).
        assert_eq!(remote(&a, &e, &bad), super::UNUSABLE_FORWARDED_CLIENT);
        assert!(!remote(&a, &e, &bad).to_canonical().is_loopback());
        assert!(!request_is_lan(&a, &e, &bad));
        assert!(forwarded_unusable(&a, &e, &bad));
        assert!(break_glass_proxied(&a, &e, &bad));
        for fine in [
            forwarded(&[b"203.0.113.9"]),
            HeaderMap::new(),
            forwarded(&[b"127.0.0.1"]),
        ] {
            assert!(!forwarded_unusable(&a, &e, &fine));
            assert!(!break_glass_proxied(&a, &e, &fine));
        }
        // An unlisted proxy was already refused.
        let unlisted = loopback_default(Vec::new());
        assert!(break_glass_proxied(&unlisted, &e, &bad));
        assert!(!forwarded_unusable(&unlisted, &e, &bad));
    }

    // REQ: API-004 (T56.3, ADR-1142) - a proxy that is not listed, not loopback, and sends proxy
    // headers is named for the sign-in limit's notice; a listed one, a loopback one and a direct
    // client are not.
    #[test]
    fn api_004_an_unlisted_proxy_is_noticed() {
        let a = loopback_default(vec![(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 32)]);
        let h = xff("203.0.113.9");
        assert_eq!(
            unlisted_proxy_peer(&a, &ext([10, 0, 0, 9]), &h),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)))
        );
        assert_eq!(unlisted_proxy_peer(&a, &ext([10, 0, 0, 5]), &h), None);
        assert_eq!(unlisted_proxy_peer(&a, &ext([127, 0, 0, 1]), &h), None);
        assert_eq!(
            unlisted_proxy_peer(&a, &ext([10, 0, 0, 9]), &HeaderMap::new()),
            None
        );
    }

    // REQ: API-004 (ADR-944) - in-process MCP calls keep the address they were made with, and
    // an explicit list is never second-guessed by the proxy rule.
    #[test]
    fn api_004_on_behalf_of_and_explicit_lists_keep_their_address() {
        let lan = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
        let a = loopback_default(Vec::new());
        let mut e = ext([127, 0, 0, 1]);
        e.insert(OnBehalfOf(lan));
        assert_eq!(remote(&a, &e, &xff("203.0.113.9")), lan);
        assert!(!break_glass_proxied(&a, &e, &xff("203.0.113.9")));

        let explicit = auth(Settings {
            disable_local_login: true,
            admin_networks: vec![(IpAddr::V4(Ipv4Addr::LOCALHOST), 8)],
            break_glass_default: false,
            ..Settings::default()
        });
        assert!(!break_glass_proxied(
            &explicit,
            &ext([127, 0, 0, 1]),
            &xff("203.0.113.9")
        ));
    }
}

#[cfg(test)]
mod legacy_tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    /// REQ: API-003, API-906 (ADR-1028, ADR-1121 point 7) — on plain HTTP a single pre-rename
    /// cookie is still read; on HTTPS only `__Host-wrendns_session` is accepted (old names are
    /// refused); and two session cookies of any name are rejected.
    #[test]
    fn api_003_the_pre_rename_session_cookie_is_still_read() {
        let old = format!("{}=abc; other=1", crate::legacy::SESSION_COOKIE);
        let (s, _, _) = presented(&headers(&[("cookie", old.as_str())]), false);
        assert_eq!(s.as_deref(), Some("abc"));
        // On HTTPS, old cookie names are refused; only `__Host-wrendns_session` is accepted.
        let (s, _, _) = presented(&headers(&[("cookie", old.as_str())]), true);
        assert_eq!(s, None);
        let plain = format!("{COOKIE}=abc");
        let (s, _, _) = presented(&headers(&[("cookie", plain.as_str())]), true);
        assert_eq!(s, None);
        let host = format!("{HOST_COOKIE}=xyz");
        let (s, _, _) = presented(&headers(&[("cookie", host.as_str())]), true);
        assert_eq!(s.as_deref(), Some("xyz"));
        // Two session cookies of any combination are never accepted (same_site_gate returns 400
        // duplicate_session_cookie and clears them).
        let both = format!("{}=old; {COOKIE}=new", crate::legacy::SESSION_COOKIE);
        let (s, _, _) = presented(&headers(&[("cookie", both.as_str())]), false);
        assert_eq!(s, None);
        let (s, _, _) = presented(&headers(&[]), false);
        assert_eq!(s, None);
    }

    /// REQ: AGT-005 (ADR-1028) — an agent's reason header in either spelling reaches the audit log.
    #[test]
    fn agt_005_the_pre_rename_reason_header_is_still_read() {
        assert_eq!(
            reason(&headers(&[(crate::legacy::REASON, "tidy up")])).as_deref(),
            Some("tidy up")
        );
        assert_eq!(
            reason(&headers(&[(REASON, "new"), (crate::legacy::REASON, "old")])).as_deref(),
            Some("new")
        );
        assert_eq!(reason(&headers(&[])), None);
    }

    /// REQ: API-003 (ADR-1028) — signing out expires both cookie names.
    #[test]
    fn api_003_sign_out_expires_the_old_cookie_too() {
        let v = crate::legacy::clear_session_cookie();
        let v = v.to_str().unwrap();
        assert!(v.starts_with(crate::legacy::SESSION_COOKIE) && v.contains("Max-Age=0"));
        assert!(clear_cookie().to_str().unwrap().starts_with(COOKIE));
    }
}

#[cfg(test)]
mod api_910_me_tests {
    use std::sync::Arc;

    use wrendns_store::state::State;

    use crate::auth::{Auth, Settings};

    /// REQ: API-910 (T43.7, ADR-1125 point 25b) — the signed-in user carries `oidcProvider` for a
    /// user created by OIDC sign-in (the UI then offers "Sign in again to update" instead of a
    /// password field), and omits it for a local user.
    #[test]
    fn api_910_me_names_the_oidc_provider_of_an_oidc_user_only() {
        let auth = Auth::new(Arc::new(State::in_memory().unwrap()), Settings::default());
        let sso = auth
            .state()
            .create_oidc_user("alice", "admin", "corp-sso", "sub-alice", 1)
            .unwrap();
        let local = auth
            .state()
            .create_user("bob", "x", "admin", false, 1)
            .unwrap();
        let json = serde_json::to_value(super::me(&auth, &sso, None).unwrap()).unwrap();
        assert_eq!(json["oidcProvider"], "corp-sso");
        let json = serde_json::to_value(super::me(&auth, &local, None).unwrap()).unwrap();
        assert!(json.get("oidcProvider").is_none(), "{json}");
    }
}
