// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.11c; ADR-1118 point 9) - `wrendns-cmdb health`: one GET of the companion's
//! own `/healthz`, for the image's `HEALTHCHECK` and the compose healthcheck. The image is
//! `FROM scratch`, so there is no curl or wget to do it; the probe uses the standard library and
//! rustls only (no runtime, no store), and exits 0 only on a `200`.
//!
//! REQ: DSC-918 (T31.24, owner decision 2026-12-18) - with the companion's own TLS
//! (`--tls-cert`, `WRENDNS_CMDB_TLS_CERT`) it asks `https://` and accepts only the leaf
//! certificate of the configured certificate file (its exact bytes): verification is pinned,
//! never turned off. Right after a renewal, until the server reloads the files (within 30 s),
//! the probe can fail once; the healthcheck's retries cover it.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs as _};
use std::time::Duration;

use rustls::pki_types::ServerName;

/// The `/healthz` address for a listener: an unspecified address (`0.0.0.0`, `::`) is asked on
/// the loopback address of the same family.
pub fn url_of(listen: SocketAddr) -> String {
    url_for(listen, false)
}

/// [`url_of`] with the scheme: `https://` when the companion serves TLS.
pub fn url_for(listen: SocketAddr, tls: bool) -> String {
    let ip = match listen.ip() {
        IpAddr::V4(a) if a.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(a) if a.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    let scheme = if tls { "https" } else { "http" };
    format!("{scheme}://{}/healthz", SocketAddr::new(ip, listen.port()))
}

/// `wrendns-cmdb health [--url U] [--listen A] [--tls-cert F]`: the address from `--url`, else
/// from the listener (`--listen`, `WRENDNS_CMDB_LISTEN`, the default) with `https://` when a
/// certificate is configured (`--tls-cert`, `WRENDNS_CMDB_TLS_CERT`).
pub fn run(
    args: &[String],
    env: impl Fn(&str) -> Option<String>,
    timeout: Duration,
) -> Result<(), String> {
    let value = |name: &str, var: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
            .or_else(|| env(var))
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let cert = value("--tls-cert", "WRENDNS_CMDB_TLS_CERT");
    let url = if let Some(u) = args
        .iter()
        .position(|a| a == "--url")
        .and_then(|i| args.get(i + 1))
    {
        u.clone()
    } else {
        let listen = value("--listen", "WRENDNS_CMDB_LISTEN")
            .unwrap_or_else(|| crate::config::DEFAULT_LISTEN.into());
        let a: SocketAddr = listen
            .parse()
            .map_err(|e| format!("--listen `{listen}`: {e}"))?;
        url_for(a, cert.is_some())
    };
    let pin = match (&cert, url.starts_with("https://")) {
        (Some(p), true) => {
            let pem = std::fs::read(p).map_err(|e| format!("{p}: {e}"))?;
            let chain = crate::tls::pem_chain(&pem).map_err(|e| format!("{p}: {e}"))?;
            chain.first().map(|c| c.as_ref().to_vec())
        }
        (None, true) => {
            return Err(
                "an https:// address needs --tls-cert (WRENDNS_CMDB_TLS_CERT): the probe accepts only the certificate in that file"
                    .into(),
            );
        }
        (_, false) => None,
    };
    probe_pinned(&url, timeout, pin.as_deref())
}

/// GETs `url` (`http://host:port/path`) and succeeds on a `200` within `timeout`.
pub fn probe(url: &str, timeout: Duration) -> Result<(), String> {
    probe_pinned(url, timeout, None)
}

/// GETs `url` and succeeds on a `200` within `timeout`. An `https://` address needs `pin`, the
/// only leaf certificate (DER) accepted.
pub fn probe_pinned(url: &str, timeout: Duration, pin: Option<&[u8]>) -> Result<(), String> {
    let (tls, rest) = if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else {
        return Err(format!(
            "`{url}`: only http:// and https:// addresses are probed"
        ));
    };
    let (authority, path) = rest
        .split_once('/')
        .map_or((rest, "/".to_owned()), |(a, p)| (a, format!("/{p}")));
    if authority.is_empty() {
        return Err(format!("`{url}` has no host"));
    }
    let with_port = if authority.ends_with(']') || !authority.contains(':') {
        format!("{authority}:{}", if tls { 443 } else { 80 })
    } else {
        authority.to_owned()
    };
    let addr = with_port
        .to_socket_addrs()
        .map_err(|e| format!("{authority}: {e}"))?
        .next()
        .ok_or_else(|| format!("{authority}: no address"))?;
    let s = TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("{addr}: {e}"))?;
    s.set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    s.set_write_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    let line = if tls {
        let Some(pin) = pin else {
            return Err("an https:// probe needs the certificate to pin".into());
        };
        let host = with_port
            .rsplit_once(':')
            .map_or(with_port.as_str(), |(h, _)| h)
            .trim_matches(['[', ']']);
        let name = ServerName::try_from(host.to_owned()).map_err(|e| format!("{host}: {e}"))?;
        let conn = rustls::ClientConnection::new(crate::tls::pinned_client(pin)?, name)
            .map_err(|e| e.to_string())?;
        exchange(rustls::StreamOwned::new(conn, s), &path, authority)
    } else {
        exchange(s, &path, authority)
    }
    .map_err(|e| format!("{addr}: {e}"))?;
    let mut parts = line.split(' ');
    match (parts.next(), parts.next()) {
        (Some(v), Some("200")) if v.starts_with("HTTP/1.") => Ok(()),
        _ if line.is_empty() => Err(format!("{addr}: no answer")),
        _ => Err(format!("{addr}: {line}")),
    }
}

/// Sends the GET and reads the answer's status line (at most 4 KiB).
fn exchange(mut s: impl Read + Write, path: &str, authority: &str) -> Result<String, String> {
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: wrendns-cmdb-health\r\nConnection: close\r\n\r\n"
    )
    .and_then(|()| s.flush())
    .map_err(|e| e.to_string())?;
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 512];
    while buf.len() < 4096 && !buf.contains(&b'\n') {
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if buf.is_empty() => return Err(e.to_string()),
            Err(_) => break,
        }
    }
    Ok(buf
        .split(|&b| b == b'\n')
        .next()
        .map(|l| String::from_utf8_lossy(l).trim().to_owned())
        .unwrap_or_default())
}
