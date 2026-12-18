// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918, API-906 (T31.24, the companion's own HTTPS origin; owner decision 2026-12-18;
//! contract v1, `docs/design/companion-plugins.md` section 7.14: "On plain HTTP, the other
//! companion endpoints answer 404") - how a request reached the companion, and the gate of the
//! contract endpoints.
//!
//! - **TLS** (`--tls-cert` and `--tls-key`): the listener serves HTTPS only, so every request
//!   came over TLS and the sign-in is on.
//! - **Plain HTTP** (neither): for development, or behind a TLS proxy that is not declared. The
//!   sign-in endpoints answer 404 (`https_required`) and the status says the sign-in is off.
//! - **Behind a TLS proxy** (`--behind-tls-proxy` with `--trusted-proxies`): plain HTTP, but a
//!   sign-in request counts as HTTPS only when it comes from a listed proxy address and carries
//!   exactly one `X-Forwarded-Proto: https`. Anything else gets the 404.
//!
//! REQ: DSC-918, API-906 (T31.24 review, item 5; contract v1 section 7.14: "Every companion
//! endpoint below answers only over HTTPS, except `manifest`, `health` and `revoke`") - the gate
//! covers every path under `/.well-known/wrendns-companion/v1/` but those three: the sign-in
//! endpoints, `embed`, `frame-origins` and any later contract endpoint (an unknown one too).
//!
//! REQ: DSC-918 (T31.24 review, item 1) - the client address the sign-in's limits count
//! ([`Transport::client_ip`]): behind a declared proxy, the right-most `X-Forwarded-For` entry
//! that is not itself a listed proxy, read only when the peer is a listed proxy; otherwise, and
//! when the header is absent or cannot be read, the peer.
//!
//! The development-only sign-in (a bearer token, debug builds with `dev-signin`) is not a sign-in
//! endpoint and is unchanged.

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::api::App;

/// An address or a network (`192.0.2.10`, `10.0.0.0/8`, `2001:db8::/32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    addr: IpAddr,
    prefix: u8,
}

impl Net {
    /// Whether `ip` is in this network (an IPv4-mapped IPv6 address counts as its IPv4 form).
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

impl std::str::FromStr for Net {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (a, p) = s.split_once('/').map_or((s, None), |(a, p)| (a, Some(p)));
        let addr: IpAddr = a
            .parse()
            .map_err(|_| format!("`{s}` is not an address or a network"))?;
        let addr = addr.to_canonical();
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            None => max,
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= max)
                .ok_or_else(|| format!("`{s}`: the prefix is 0 to {max}"))?,
        };
        Ok(Self { addr, prefix })
    }
}

impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let max = if self.addr.is_ipv4() { 32 } else { 128 };
        if self.prefix == max {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}

/// Parses a comma- or space-separated list of addresses and networks.
pub fn parse_list(s: &str) -> Result<Vec<Net>, String> {
    s.split([',', ' '])
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::parse)
        .collect()
}

/// How requests reach the companion's listener.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Transport {
    /// Plain HTTP: the sign-in endpoints answer 404.
    #[default]
    Plain,
    /// The listener serves HTTPS only.
    Tls,
    /// Plain HTTP behind a TLS proxy at one of these addresses.
    Proxy(Vec<Net>),
}

/// The transport as the status and the settings show it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    None,
    Tls,
    BehindTlsProxy,
}

impl Transport {
    pub fn mode(&self) -> Mode {
        match self {
            Self::Plain => Mode::None,
            Self::Tls => Mode::Tls,
            Self::Proxy(_) => Mode::BehindTlsProxy,
        }
    }

    /// Whether the sign-in endpoints can answer at all in this mode.
    pub fn signin_possible(&self) -> bool {
        !matches!(self, Self::Plain)
    }

    /// Whether a request with `headers` from `peer` came over HTTPS.
    pub fn is_https(&self, headers: &HeaderMap, peer: Option<IpAddr>) -> bool {
        match self {
            Self::Plain => false,
            Self::Tls => true,
            Self::Proxy(nets) => {
                let Some(peer) = peer else { return false };
                if !nets.iter().any(|n| n.contains(peer)) {
                    return false;
                }
                let mut v = headers.get_all("x-forwarded-proto").iter();
                match (v.next(), v.next()) {
                    (Some(p), None) => p
                        .to_str()
                        .is_ok_and(|p| p.trim().eq_ignore_ascii_case("https")),
                    _ => false,
                }
            }
        }
    }
}

impl Transport {
    /// REQ: DSC-918 (T31.24 review, item 1) - the client address a request comes from, for the
    /// sign-in's rate limit and the caps of its pending store. Behind a declared proxy, and only
    /// when the peer is one of the listed addresses, the `X-Forwarded-For` entries (every such
    /// header, in order) are read from the right: listed proxies are skipped and the first other
    /// address is the client. An entry that is not an address (with or without a port) before
    /// that one, or no such entry at all, leaves the peer. A peer that is not listed, and every
    /// other mode, never has its `X-Forwarded-For` read: the client is the peer.
    pub fn client_ip(&self, headers: &HeaderMap, peer: Option<IpAddr>) -> Option<IpAddr> {
        let Self::Proxy(nets) = self else { return peer };
        let p = peer?;
        if !nets.iter().any(|n| n.contains(p)) {
            return peer;
        }
        let mut entries = Vec::new();
        for v in headers.get_all("x-forwarded-for") {
            let Ok(v) = v.to_str() else { return peer };
            entries.extend(v.split(',').map(str::trim));
        }
        for e in entries.iter().rev() {
            let Some(ip) = forwarded_addr(e) else {
                return peer;
            };
            if !nets.iter().any(|n| n.contains(ip)) {
                return Some(ip.to_canonical());
            }
        }
        peer
    }
}

/// One `X-Forwarded-For` entry: `192.0.2.1`, `2001:db8::1`, `192.0.2.1:4711` or
/// `[2001:db8::1]:4711`.
fn forwarded_addr(e: &str) -> Option<IpAddr> {
    e.parse::<IpAddr>()
        .ok()
        .or_else(|| e.parse::<SocketAddr>().ok().map(|s| s.ip()))
        .or_else(|| {
            e.strip_prefix('[')
                .and_then(|r| r.strip_suffix(']'))
                .and_then(|r| r.parse::<IpAddr>().ok())
        })
}

/// Serializes a transport as its [`Mode`] (the settings' `https`).
pub fn serialize_mode<S: serde::Serializer>(t: &Transport, s: S) -> Result<S::Ok, S::Error> {
    t.mode().serialize(s)
}

/// The answer of a sign-in endpoint on plain HTTP.
pub fn https_required() -> Response {
    let mut r = (
        StatusCode::NOT_FOUND,
        axum::Json(serde_json::json!({
            "error": "The CMDB signs people in only over HTTPS.",
            "code": "https_required",
        })),
    )
        .into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// The contract paths that answer on plain HTTP too: the node probes them over the registered
/// upstream (contract v1 section 7.14).
const OPEN_ON_HTTP: [&str; 3] = ["manifest", "health", "revoke"];

/// Whether `path` is a contract path that answers only over HTTPS.
pub fn https_only(path: &str) -> bool {
    let prefix = crate::signin::routes::PREFIX;
    let Some(rest) = path.strip_prefix(prefix) else {
        return false;
    };
    match rest.strip_prefix('/') {
        Some(name) => !OPEN_ON_HTTP.contains(&name),
        None => rest.is_empty(),
    }
}

/// REQ: DSC-918, API-906 (T31.24 review, item 5) - the gate in front of every contract endpoint
/// but `manifest`, `health` and `revoke`: 404 (`https_required`) unless the request came over
/// HTTPS. Other paths (the API, the pages) pass.
pub async fn contract_gate(State(app): State<App>, req: Request, next: Next) -> Response {
    if !https_only(req.uri().path()) {
        return next.run(req).await;
    }
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    if app.settings.transport.is_https(req.headers(), peer) {
        next.run(req).await
    } else {
        https_required()
    }
}
