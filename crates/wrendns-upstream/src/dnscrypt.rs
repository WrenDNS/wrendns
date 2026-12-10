//! DNSCrypt v2 upstreams and DNS stamps (REQ: UPS-003, `spec/04` §2; T7.24).
//!
//! `sdns://` stamps name a server: DNSCrypt stamps become this transport; DoH, DoT, and DoQ
//! stamps become the matching URL (the router maps them). For DNSCrypt:
//! 1. The resolver's certificate is a TXT record of the provider name, fetched in clear and
//!    checked with the provider's Ed25519 key from the stamp (and its validity dates); the
//!    best one wins (newest construction, then highest serial), refreshed hourly.
//! 2. Each query is padded (ISO 7816-4, to 64 bytes, at least 256 over UDP) and boxed
//!    (X25519 + XChaCha20-Poly1305 or XSalsa20-Poly1305, as the certificate says) with a
//!    fresh nonce, then sent as `client-magic || client-pk || nonce/2 || box`. The answer
//!    `r6fnvWj8 || nonce || box` must echo our nonce half; a truncated one is asked again
//!    over TCP.

use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[allow(deprecated)] // generic-array 0.14, through crypto_secretbox 0.1 (aead 0.5)
use crypto_secretbox::aead::generic_array::GenericArray;
use crypto_secretbox::{AeadInPlace, Kdf, KeyInit, XChaCha20Poly1305, XSalsa20Poly1305};
use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use wrendns_proto::{NameBuf, rtype};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::upstream::ExchangeError;

const RESOLVER_MAGIC: &[u8; 8] = b"r6fnvWj8";
const CERT_MAGIC: &[u8; 4] = b"DNSC";
/// After a refresh of a still-valid certificate fails, queries use it for this long before the
/// next refresh is tried (REQ: UPS-003, ADR-1144).
const REFRESH_RETRY: Duration = Duration::from_secs(30);
const TAG: usize = 16;

/// A parsed `sdns://` stamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stamp {
    DnsCrypt {
        addr: SocketAddr,
        provider_pk: [u8; 32],
        provider_name: String,
    },
    /// DoH: the server address (if pinned), its TLS name, and the path.
    Doh {
        addr: Option<String>,
        hostname: String,
        port: u16,
        path: String,
        /// REQ: UPS-003 (T9.17) — SHA-256 of the TBS part of a certificate in the server's
        /// chain; one must match (empty: no pinning).
        hashes: Vec<[u8; 32]>,
    },
    /// DoT or DoQ: the server address (if pinned) and its TLS name.
    Dot {
        addr: Option<String>,
        hostname: String,
        port: u16,
        quic: bool,
        /// REQ: UPS-003 (T9.17) — as for DoH.
        hashes: Vec<[u8; 32]>,
    },
}

/// URL-safe base64 without padding (the stamp encoding).
fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        }))
    };
    let bytes: Vec<u8> = s.bytes().filter(|b| *b != b'=').collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, b) in chunk.iter().enumerate() {
            n |= val(*b)? << (18 - 6 * i);
        }
        let take = match chunk.len() {
            4 => 3,
            3 => 2,
            2 => 1,
            _ => return None,
        };
        for i in 0..take {
            out.push(u8::try_from((n >> (16 - 8 * i)) & 0xff).ok()?);
        }
    }
    Some(out)
}

/// A length-prefixed field.
fn lp<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::from(*b.first()?);
    let v = b.get(1..1 + len)?;
    *b = &b[1 + len..];
    Some(v)
}

/// A variable-length set (the certificate hashes): items whose length has the high bit set
/// continue. Empty items are skipped; a hash that isn't 32 bytes is malformed.
fn vlp_hashes(b: &mut &[u8]) -> Option<Vec<[u8; 32]>> {
    let mut out = Vec::new();
    loop {
        let l = *b.first()?;
        let len = usize::from(l & 0x7f);
        let item = b.get(1..1 + len)?;
        if !item.is_empty() {
            out.push(item.try_into().ok()?);
        }
        *b = &b[1 + len..];
        if l & 0x80 == 0 {
            return Some(out);
        }
    }
}

fn text(b: &[u8]) -> Option<String> {
    String::from_utf8(b.to_vec()).ok()
}

/// REQ: UPS-003 (T9.9) — an anonymized DNSCrypt relay: a relay stamp (type 0x81, just an
/// address, no properties) or `ip:port`.
pub fn parse_relay(s: &str) -> Result<SocketAddr, String> {
    let Some(body) = s.strip_prefix("sdns://") else {
        return parse_addr(s, 443).ok_or_else(|| format!("relay `{s}`: not ip:port"));
    };
    let raw = b64url_decode(body).ok_or("not a valid relay stamp (base64)")?;
    match raw.split_first() {
        Some((0x81, mut b)) => {
            let addr = lp(&mut b).and_then(text).ok_or("a malformed relay stamp")?;
            parse_addr(&addr, 443).ok_or_else(|| format!("relay stamp address `{addr}`"))
        }
        _ => Err("not a relay stamp (sdns://g…)".to_owned()),
    }
}

/// REQ: UPS-003 (T9.9) — what goes to the relay: the anonymized-DNSCrypt header (magic,
/// the server's address as IPv6, its port), then the packet unchanged.
fn relayed(server: SocketAddr, packet: &[u8]) -> Vec<u8> {
    let ip = match server.ip() {
        std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        std::net::IpAddr::V6(v6) => v6,
    };
    let mut out = Vec::with_capacity(28 + packet.len());
    out.extend_from_slice(&[0xff; 8]);
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&ip.octets());
    out.extend_from_slice(&server.port().to_be_bytes());
    out.extend_from_slice(packet);
    out
}

/// Parses `sdns://…` (DNSCrypt, DoH, DoT, DoQ stamps).
pub fn parse_stamp(s: &str) -> Result<Stamp, String> {
    let body = s
        .strip_prefix("sdns://")
        .ok_or("a stamp starts with sdns://")?;
    let raw = b64url_decode(body).ok_or("not a valid stamp (base64)")?;
    let bad = || "a malformed stamp".to_owned();
    let (&kind, rest) = raw.split_first().ok_or_else(bad)?;
    let mut b = rest.get(8..).ok_or_else(bad)?; // props (u64, little-endian)
    match kind {
        0x01 => {
            let addr = text(lp(&mut b).ok_or_else(bad)?).ok_or_else(bad)?;
            let addr = parse_addr(&addr, 443).ok_or_else(|| format!("stamp address `{addr}`"))?;
            let pk: [u8; 32] = lp(&mut b)
                .and_then(|k| k.try_into().ok())
                .ok_or("the stamp's provider key isn't 32 bytes")?;
            let name = text(lp(&mut b).ok_or_else(bad)?).ok_or_else(bad)?;
            Ok(Stamp::DnsCrypt {
                addr,
                provider_pk: pk,
                provider_name: name,
            })
        }
        0x02..=0x04 => {
            let addr = text(lp(&mut b).ok_or_else(bad)?).ok_or_else(bad)?;
            let hashes = vlp_hashes(&mut b).ok_or_else(bad)?;
            let host_port = text(lp(&mut b).ok_or_else(bad)?).ok_or_else(bad)?;
            // The host name may carry a port (`dns.example:443`).
            let default_port = if kind == 0x02 { 443 } else { 853 };
            let (hostname, port) = match host_port.rsplit_once(':') {
                Some((h, p)) if !h.contains(':') => (h.to_owned(), p.parse().map_err(|_| bad())?),
                _ => (host_port, default_port),
            };
            let addr = (!addr.is_empty()).then_some(addr);
            if kind == 0x02 {
                let path = text(lp(&mut b).ok_or_else(bad)?).ok_or_else(bad)?;
                Ok(Stamp::Doh {
                    addr,
                    hostname,
                    port,
                    path,
                    hashes,
                })
            } else {
                Ok(Stamp::Dot {
                    addr,
                    hostname,
                    port,
                    quic: kind == 0x04,
                    hashes,
                })
            }
        }
        other => Err(format!(
            "stamp type {other:#04x} isn't supported (DNSCrypt, DoH, DoT, DoQ are)"
        )),
    }
}

/// `1.2.3.4`, `1.2.3.4:443`, `[2001:db8::1]:443`.
fn parse_addr(s: &str, default_port: u16) -> Option<SocketAddr> {
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Some(a);
    }
    let ip = s.trim_start_matches('[').trim_end_matches(']');
    ip.parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, default_port))
}

/// The construction a certificate names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Construction {
    XSalsa20Poly1305 = 1,
    XChaCha20Poly1305 = 2,
}

/// A checked resolver certificate.
#[derive(Debug, Clone)]
struct Cert {
    construction: Construction,
    resolver_pk: [u8; 32],
    client_magic: [u8; 8],
    serial: u32,
    valid_until: u32,
    fetched: Instant,
}

fn unix_now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u32::try_from(d.as_secs()).unwrap_or(u32::MAX))
}

/// Parses and checks one certificate (the TXT record's bytes).
fn parse_cert(b: &[u8], provider: &ed25519_dalek::VerifyingKey, now: u32) -> Option<Cert> {
    if b.len() < 124 || &b[..4] != CERT_MAGIC {
        return None;
    }
    let construction = match u16::from_be_bytes([b[4], b[5]]) {
        1 => Construction::XSalsa20Poly1305,
        2 => Construction::XChaCha20Poly1305,
        _ => return None,
    };
    let sig = ed25519_dalek::Signature::from_slice(&b[8..72]).ok()?;
    provider.verify_strict(&b[72..], &sig).ok()?;
    let u32_at = |i: usize| u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    let (serial, start, end) = (u32_at(112), u32_at(116), u32_at(120));
    if now < start || now > end {
        return None;
    }
    Some(Cert {
        construction,
        resolver_pk: b[72..104].try_into().ok()?,
        client_magic: b[104..112].try_into().ok()?,
        serial,
        valid_until: end,
        fetched: Instant::now(),
    })
}

/// ISO/IEC 7816-4 padding to a multiple of 64 (at least `min`).
fn pad(msg: &[u8], min: usize) -> Vec<u8> {
    let len = (msg.len() + 1).max(min).div_ceil(64) * 64;
    let mut v = Vec::with_capacity(len + TAG);
    v.extend_from_slice(msg);
    v.push(0x80);
    v.resize(len, 0);
    v
}

fn unpad(mut v: Vec<u8>) -> Option<Vec<u8>> {
    let end = v.iter().rposition(|b| *b != 0)?;
    if v[end] != 0x80 {
        return None;
    }
    v.truncate(end);
    Some(v)
}

/// The client's (or, in tests, the resolver's) X25519 secret key. It is wiped on drop; copies
/// of the 32 bytes made by value while it is built, or inside the library per query, are not.
///
/// REQ: UPS-003 (NFR-005) — X25519 on `x25519-dalek` 3 (`curve25519-dalek` 5.1), not the
/// `crypto_box` crate, whose `curve25519-dalek` 4.1.3 has no fix for RUSTSEC-2026-0620.
struct SecretKey(StaticSecret);

impl SecretKey {
    fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(StaticSecret::from(bytes))
    }

    /// A fresh key from the operating system's random source.
    fn generate() -> Result<Self, getrandom::Error> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *bytes)?;
        Ok(Self(StaticSecret::from(*bytes)))
    }

    fn public_key(&self) -> [u8; 32] {
        PublicKey::from(&self.0).to_bytes()
    }
}

/// The box for a certificate's construction: libsodium's `crypto_box_beforenm` key (the
/// X25519 shared secret through `HSalsa20`, or `HChaCha20`, with an all-zero input), then a
/// `crypto_secretbox`. The key is wiped when the box is dropped.
enum Box2 {
    Salsa(XSalsa20Poly1305),
    ChaCha(XChaCha20Poly1305),
}

#[allow(deprecated)] // generic-array 0.14, through crypto_secretbox 0.1 (aead 0.5)
impl Box2 {
    /// `None` when the peer key is of low order: the shared secret is then the same for every
    /// secret key (all zero), and the box would protect nothing. libsodium's `crypto_box_beforenm`
    /// refuses it too (`SharedSecret::was_contributory`; owner decision 2026-11-29, ADR-079).
    /// An honest resolver or client never has such a key. The one remaining difference from the
    /// `crypto_box` 0.9 library this replaced is the scalar: `x25519-dalek` multiplies by the
    /// RFC 7748 clamped scalar, as libsodium does, where `crypto_box` 0.9 used the unclamped
    /// scalar reduced modulo the group order. The two agree for every honest key.
    fn new(c: Construction, their: &[u8; 32], ours: &SecretKey) -> Option<Self> {
        let shared = ours.0.diffie_hellman(&PublicKey::from(*their));
        if !shared.was_contributory() {
            return None;
        }
        let shared_key = GenericArray::from_slice(shared.as_bytes());
        let zero = GenericArray::default();
        Some(match c {
            Construction::XSalsa20Poly1305 => {
                let key = Zeroizing::new(XSalsa20Poly1305::kdf(shared_key, &zero));
                Self::Salsa(XSalsa20Poly1305::new(&key))
            }
            Construction::XChaCha20Poly1305 => {
                let key = Zeroizing::new(XChaCha20Poly1305::kdf(shared_key, &zero));
                Self::ChaCha(XChaCha20Poly1305::new(&key))
            }
        })
    }

    /// libsodium's `crypto_box_easy` layout: tag, then ciphertext.
    fn seal(&self, nonce: &[u8; 24], mut msg: Vec<u8>) -> Option<Vec<u8>> {
        let n = GenericArray::from_slice(nonce);
        let tag = match self {
            Self::Salsa(b) => b.encrypt_in_place_detached(n, b"", &mut msg).ok()?,
            Self::ChaCha(b) => b.encrypt_in_place_detached(n, b"", &mut msg).ok()?,
        };
        let mut out = Vec::with_capacity(TAG + msg.len());
        out.extend_from_slice(&tag);
        out.extend(msg);
        Some(out)
    }

    fn open(&self, nonce: &[u8; 24], sealed: &[u8]) -> Option<Vec<u8>> {
        let (tag, ct) = sealed.split_at_checked(TAG)?;
        let n = GenericArray::from_slice(nonce);
        let mut msg = ct.to_vec();
        let t = GenericArray::from_slice(tag);
        match self {
            Self::Salsa(b) => b.decrypt_in_place_detached(n, b"", &mut msg, t).ok()?,
            Self::ChaCha(b) => b.decrypt_in_place_detached(n, b"", &mut msg, t).ok()?,
        }
        Some(msg)
    }
}

/// The DNSCrypt transport of one upstream.
pub(crate) struct DnsCrypt {
    addr: SocketAddr,
    /// REQ: UPS-003 (T9.9) — everything goes through this anonymized relay when set.
    relay: Option<SocketAddr>,
    provider: ed25519_dalek::VerifyingKey,
    provider_name: NameBuf,
    secret: SecretKey,
    public: [u8; 32],
    cert: Mutex<Option<Cert>>,
    fetching: tokio::sync::Mutex<()>,
    /// How old a certificate may get before a query refreshes it (an hour; tests make it
    /// shorter).
    refresh_after: Duration,
    /// Set when a refresh failed while the certificate was still good: no other refresh is
    /// tried before this time.
    retry_after: Mutex<Option<Instant>>,
}

impl std::fmt::Debug for DnsCrypt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsCrypt")
            .field("addr", &self.addr)
            .field("relay", &self.relay)
            .finish_non_exhaustive()
    }
}

impl DnsCrypt {
    pub(crate) fn new(
        addr: SocketAddr,
        provider_pk: [u8; 32],
        provider_name: &str,
        relay: Option<SocketAddr>,
    ) -> Result<Self, String> {
        let provider = ed25519_dalek::VerifyingKey::from_bytes(&provider_pk)
            .map_err(|_| "the stamp's provider key isn't a valid Ed25519 key".to_owned())?;
        let name = NameBuf::from_presentation(provider_name)
            .map_err(|_| format!("provider name `{provider_name}`"))?;
        let secret = SecretKey::generate().map_err(|_| {
            "the operating system gave no random bytes for the DNSCrypt key".to_owned()
        })?;
        let public = secret.public_key();
        Ok(Self {
            addr,
            relay,
            provider,
            provider_name: name,
            secret,
            public,
            cert: Mutex::new(None),
            fetching: tokio::sync::Mutex::new(()),
            refresh_after: Duration::from_secs(3600),
            retry_after: Mutex::new(None),
        })
    }

    /// The current certificate (fetched when missing, older than an hour, or expired).
    ///
    /// REQ: UPS-003 (T56.5, ADR-1144) — the whole call, the wait for another query's fetch
    /// included, ends within `budget`. While a fetch is under way, a certificate that has not yet
    /// expired is used as it is; with none, the wait for the fetch is bounded. A refresh that
    /// fails while the certificate has not expired ends with that certificate, and the next
    /// refresh is not tried before [`REFRESH_RETRY`] has passed.
    async fn cert(&self, budget: Duration) -> Result<Cert, ExchangeError> {
        let started = Instant::now();
        let usable = |c: &Option<Cert>| c.as_ref().filter(|c| c.valid_until > unix_now()).cloned();
        // Fresh enough, or a refresh failed lately and the certificate still holds.
        let in_hand = || {
            let c = self.cert.lock();
            usable(&c).filter(|c| {
                c.fetched.elapsed() < self.refresh_after
                    || self.retry_after.lock().is_some_and(|t| Instant::now() < t)
            })
        };
        if let Some(c) = in_hand() {
            return Ok(c);
        }
        let _one = if let Ok(g) = self.fetching.try_lock() {
            g
        } else {
            if let Some(c) = usable(&self.cert.lock()) {
                return Ok(c);
            }
            tokio::time::timeout(budget, self.fetching.lock())
                .await
                .map_err(|_| ExchangeError::Timeout)?
        };
        if let Some(c) = in_hand() {
            return Ok(c);
        }
        let left = budget.saturating_sub(started.elapsed());
        if left.is_zero() {
            // No time to ask: nothing is sent.
            return usable(&self.cert.lock()).ok_or(ExchangeError::Timeout);
        }
        match self.fetch(left).await {
            Ok(best) => {
                *self.cert.lock() = Some(best.clone());
                *self.retry_after.lock() = None;
                Ok(best)
            }
            Err(e) => {
                let old = usable(&self.cert.lock());
                if old.is_some() {
                    // Once per retry window: the certificate in hand still answers.
                    tracing::debug!(error = ?e, upstream = %self.addr, "certificate refresh failed; keeping the current one");
                    *self.retry_after.lock() = Some(Instant::now() + REFRESH_RETRY);
                }
                old.ok_or(e)
            }
        }
    }

    /// The certificate the server offers, asked for within `timeout`.
    async fn fetch(&self, timeout: Duration) -> Result<Cert, ExchangeError> {
        let resp = plain_query(
            self.addr,
            self.relay,
            &self.provider_name,
            rtype::TXT,
            timeout,
        )
        .await?;
        let now = unix_now();
        best_cert(&txt_records(&resp), &self.provider, now, &self.secret)
    }

    /// One encrypted exchange of `query` (a whole DNS message): the certificate (when it has to
    /// be fetched) within `budget`, the first round within `timeout`, and a truncated answer's
    /// TCP retry within `budget`.
    ///
    /// REQ: UPS-003 (T56.5, ADR-1144) — like the UDP transport, `timeout` is the query's
    /// (possibly adaptive) one, calibrated on small UDP answers; what needs TCP gets `budget`, the
    /// upstream's configured timeout or the query's if that is longer.
    pub(crate) async fn exchange(
        &self,
        query: &[u8],
        timeout: Duration,
        budget: Duration,
    ) -> Result<Vec<u8>, ExchangeError> {
        let cert = self.cert(budget).await?;
        let b = Box2::new(cert.construction, &cert.resolver_pk, &self.secret)
            .ok_or(ExchangeError::UnusableKey)?;
        let resp = self.round(&b, &cert, query, false, timeout).await?;
        if wrendns_proto::Header::parse(&resp).is_some_and(|h| h.flags.tc()) {
            return self.round(&b, &cert, query, true, budget).await;
        }
        Ok(resp)
    }

    async fn round(
        &self,
        b: &Box2,
        cert: &Cert,
        query: &[u8],
        tcp: bool,
        timeout: Duration,
    ) -> Result<Vec<u8>, ExchangeError> {
        let half: [u8; 12] = rand::random();
        // DNSCrypt v2: a query's 24-byte nonce is the client's random 12 bytes followed by 12 zero
        // bytes; the server's half comes back in the response. The zeros are the protocol's, not a
        // fixed secret (CodeQL rust/hard-coded-cryptographic-value is a false positive here).
        let mut nonce = [0u8; 24];
        nonce[..12].copy_from_slice(&half);
        let sealed = b
            .seal(&nonce, pad(query, if tcp { 0 } else { 256 }))
            .ok_or(ExchangeError::BadResponse)?;
        let mut packet = Vec::with_capacity(52 + sealed.len());
        packet.extend_from_slice(&cert.client_magic);
        packet.extend_from_slice(&self.public);
        packet.extend_from_slice(&half);
        packet.extend(sealed);
        let (to, packet) = match self.relay {
            Some(r) => (r, relayed(self.addr, &packet)),
            None => (self.addr, packet),
        };
        let raw = tokio::time::timeout(timeout, async {
            if tcp {
                tcp_round(to, &packet).await
            } else {
                udp_round(to, &packet, &half).await
            }
        })
        .await
        .map_err(|_| ExchangeError::Timeout)??;
        if raw.len() < 32 + TAG || &raw[..8] != RESOLVER_MAGIC || raw[8..20] != half {
            return Err(ExchangeError::BadResponse);
        }
        let n: [u8; 24] = raw[8..32]
            .try_into()
            .map_err(|_| ExchangeError::BadResponse)?;
        let plain = b.open(&n, &raw[32..]).ok_or(ExchangeError::BadResponse)?;
        unpad(plain).ok_or(ExchangeError::BadResponse)
    }
}

async fn udp_round(
    addr: SocketAddr,
    packet: &[u8],
    half: &[u8; 12],
) -> Result<Vec<u8>, ExchangeError> {
    let bind: SocketAddr = if addr.is_ipv4() {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let s = UdpSocket::bind(bind).await?;
    s.connect(addr).await?;
    s.send(packet).await?;
    let mut buf = vec![0u8; 4096];
    loop {
        let n = s.recv(&mut buf).await?;
        // Ignore anything that isn't an answer to this query (stray or spoofed).
        if n >= 20 && &buf[..8] == RESOLVER_MAGIC && buf[8..20] == *half {
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

async fn tcp_round(addr: SocketAddr, packet: &[u8]) -> Result<Vec<u8>, ExchangeError> {
    let mut s = TcpStream::connect(addr).await?;
    let mut framed = Vec::with_capacity(packet.len() + 2);
    framed.extend_from_slice(
        &u16::try_from(packet.len())
            .map_err(|_| ExchangeError::BadResponse)?
            .to_be_bytes(),
    );
    framed.extend_from_slice(packet);
    s.write_all(&framed).await?;
    let mut lb = [0u8; 2];
    s.read_exact(&mut lb).await?;
    let mut buf = vec![0u8; usize::from(u16::from_be_bytes(lb))];
    s.read_exact(&mut buf).await?;
    Ok(buf)
}

/// A plain (unencrypted) query: the certificate fetch.
async fn plain_query(
    server: SocketAddr,
    relay: Option<SocketAddr>,
    name: &NameBuf,
    qtype: u16,
    timeout: Duration,
) -> Result<Vec<u8>, ExchangeError> {
    let id: u16 = rand::random();
    let mut buf = [0u8; 512];
    let edns = wrendns_proto::EdnsOut {
        udp_payload: 1232,
        dnssec_ok: false,
        ede: None,
    };
    let len = wrendns_proto::build_query(&mut buf, id, name, qtype, 1, true, Some(edns))
        .map_err(|_| ExchangeError::BadResponse)?;
    let q = &buf[..len];
    // REQ: UPS-003 (T9.9) — through the relay, the certificate query carries the header too.
    let (addr, sent) = match relay {
        Some(r) => (r, relayed(server, q)),
        None => (server, q.to_vec()),
    };
    // REQ: UPS-003 (T56.5, ADR-1144) — one deadline for the whole fetch; the UDP exchange and
    // each step of the TCP one (connect, write, both reads) end at it.
    let deadline = tokio::time::Instant::now() + timeout;
    let resp = tokio::time::timeout_at(deadline, async {
        let bind: SocketAddr = if addr.is_ipv4() {
            (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let s = UdpSocket::bind(bind).await?;
        s.connect(addr).await?;
        s.send(&sent).await?;
        let mut r = vec![0u8; 4096];
        loop {
            let n = s.recv(&mut r).await?;
            if crate::upstream::matches_query(&r[..n], q, id) {
                r.truncate(n);
                return Ok::<_, ExchangeError>(r);
            }
        }
    })
    .await
    .map_err(|_| ExchangeError::Timeout)??;
    if wrendns_proto::Header::parse(&resp).is_some_and(|h| h.flags.tc()) {
        // Certificates sets can be large: ask again over TCP.
        let r = tokio::time::timeout_at(deadline, async {
            let mut s = TcpStream::connect(addr).await?;
            let mut framed = u16::try_from(sent.len())
                .unwrap_or(0)
                .to_be_bytes()
                .to_vec();
            framed.extend_from_slice(&sent);
            s.write_all(&framed).await?;
            let mut lb = [0u8; 2];
            s.read_exact(&mut lb).await?;
            let mut r = vec![0u8; usize::from(u16::from_be_bytes(lb))];
            s.read_exact(&mut r).await?;
            Ok::<_, ExchangeError>(r)
        })
        .await
        .map_err(|_| ExchangeError::Timeout)??;
        // Like the UDP answer, it must answer this query.
        if !crate::upstream::matches_query(&r, q, id) {
            return Err(ExchangeError::BadResponse);
        }
        return Ok(r);
    }
    Ok(resp)
}

/// Each TXT record's data (its character-strings joined).
fn txt_records(msg: &[u8]) -> Vec<Vec<u8>> {
    let Ok(it) = wrendns_proto::records(msg) else {
        return Vec::new();
    };
    it.flatten()
        .filter(|r| r.section == wrendns_proto::Section::Answer && r.rtype == rtype::TXT)
        .map(|r| {
            let mut d = r.rdata(msg);
            let mut out = Vec::new();
            while let Some((&l, rest)) = d.split_first() {
                let l = usize::from(l).min(rest.len());
                out.extend_from_slice(&rest[..l]);
                d = &rest[l..];
            }
            out
        })
        .collect()
}

/// The best certificate among the TXT records: the newest construction, then the highest serial,
/// of those that validate and whose resolver key gives a usable box. A certificate with a
/// low-order key is skipped like one that fails validation; with none left the error says the
/// key is not usable (or `BadResponse` when no certificate validated at all).
fn best_cert(
    records: &[Vec<u8>],
    provider: &ed25519_dalek::VerifyingKey,
    now: u32,
    ours: &SecretKey,
) -> Result<Cert, ExchangeError> {
    let mut valid = false;
    let best = records
        .iter()
        .filter_map(|t| parse_cert(t, provider, now))
        .inspect(|_| valid = true)
        .filter(|c| Box2::new(c.construction, &c.resolver_pk, ours).is_some())
        .max_by_key(|c| (c.construction, c.serial));
    match best {
        Some(c) => Ok(c),
        None if valid => Err(ExchangeError::UnusableKey),
        None => Err(ExchangeError::BadResponse),
    }
}

/// A test resolver's side of the protocol (tests here and in `tests/`).
#[doc(hidden)]
pub mod server {
    use super::{Box2, CERT_MAGIC, Construction, RESOLVER_MAGIC, SecretKey, pad, unpad};
    use ed25519_dalek::Signer;

    /// A resolver key pair and its signed certificate.
    pub struct TestResolver {
        secret: SecretKey,
        pub provider: ed25519_dalek::SigningKey,
        pub cert: Vec<u8>,
        pub client_magic: [u8; 8],
        construction: Construction,
    }

    impl std::fmt::Debug for TestResolver {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("TestResolver").finish_non_exhaustive()
        }
    }

    impl TestResolver {
        /// `xchacha`: es-version 2, else 1.
        pub fn new(xchacha: bool) -> Self {
            let secret = SecretKey::from_bytes(rand::random());
            let provider = ed25519_dalek::SigningKey::from_bytes(&rand::random());
            let construction = if xchacha {
                Construction::XChaCha20Poly1305
            } else {
                Construction::XSalsa20Poly1305
            };
            let client_magic: [u8; 8] = rand::random();
            let now = super::unix_now();
            let mut signed = Vec::new();
            signed.extend_from_slice(&secret.public_key());
            signed.extend_from_slice(&client_magic);
            signed.extend_from_slice(&7u32.to_be_bytes());
            signed.extend_from_slice(&(now - 60).to_be_bytes());
            signed.extend_from_slice(&(now + 86_400).to_be_bytes());
            let sig = provider.sign(&signed);
            let mut cert = CERT_MAGIC.to_vec();
            cert.extend_from_slice(&(construction as u16).to_be_bytes());
            cert.extend_from_slice(&0u16.to_be_bytes());
            cert.extend_from_slice(&sig.to_bytes());
            cert.extend(signed);
            Self {
                secret,
                provider,
                cert,
                client_magic,
                construction,
            }
        }

        /// Decrypts a query packet: (the DNS query, the client key, the client nonce half).
        pub fn open(&self, packet: &[u8]) -> Option<(Vec<u8>, [u8; 32], [u8; 12])> {
            if packet.len() < 52 || packet[..8] != self.client_magic {
                return None;
            }
            let pk: [u8; 32] = packet[8..40].try_into().ok()?;
            let half: [u8; 12] = packet[40..52].try_into().ok()?;
            // The query nonce: the client's 12 bytes, then 12 zero bytes (DNSCrypt v2).
            let mut nonce = [0u8; 24];
            nonce[..12].copy_from_slice(&half);
            let b = Box2::new(self.construction, &pk, &self.secret)?;
            let q = unpad(b.open(&nonce, &packet[52..])?)?;
            Some((q, pk, half))
        }

        /// Encrypts a response for that client.
        pub fn seal(&self, resp: &[u8], pk: &[u8; 32], half: &[u8; 12]) -> Option<Vec<u8>> {
            // The response nonce: the client's half, then a fresh random server half (DNSCrypt v2).
            let mut nonce = [0u8; 24];
            nonce[..12].copy_from_slice(half);
            nonce[12..].copy_from_slice(&rand::random::<[u8; 12]>());
            let b = Box2::new(self.construction, pk, &self.secret)?;
            let sealed = b.seal(&nonce, pad(resp, 0))?;
            let mut out = RESOLVER_MAGIC.to_vec();
            out.extend_from_slice(&nonce);
            out.extend(sealed);
            Some(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn box2(c: Construction, their: &[u8; 32], ours: &SecretKey) -> Box2 {
        Box2::new(c, their, ours).unwrap()
    }

    /// REQ: UPS-003 — stamps: DNSCrypt (address, provider key, name), DoH, DoT.
    #[test]
    fn ups_003_stamps() {
        // Built here: 0x01, props, "127.0.0.1:5443", 32-byte key, "2.dnscrypt-cert.test".
        let mut raw = vec![0x01];
        raw.extend_from_slice(&1u64.to_le_bytes());
        for f in [
            b"127.0.0.1:5443".as_slice(),
            &[7u8; 32],
            b"2.dnscrypt-cert.test",
        ] {
            raw.push(u8::try_from(f.len()).unwrap());
            raw.extend_from_slice(f);
        }
        let stamp = format!("sdns://{}", b64url(&raw));
        let s = parse_stamp(&stamp).unwrap();
        assert_eq!(
            s,
            Stamp::DnsCrypt {
                addr: "127.0.0.1:5443".parse().unwrap(),
                provider_pk: [7u8; 32],
                provider_name: "2.dnscrypt-cert.test".into()
            }
        );
        // DoH: addr, empty hash set, hostname, path.
        let mut raw = vec![0x02];
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&[7]);
        raw.extend_from_slice(b"9.9.9.9");
        raw.push(0);
        raw.push(13);
        raw.extend_from_slice(b"dns.quad9.net");
        raw.push(10);
        raw.extend_from_slice(b"/dns-query");
        assert_eq!(
            parse_stamp(&format!("sdns://{}", b64url(&raw))).unwrap(),
            Stamp::Doh {
                addr: Some("9.9.9.9".into()),
                hostname: "dns.quad9.net".into(),
                port: 443,
                path: "/dns-query".into(),
                hashes: vec![],
            }
        );
        // REQ: UPS-003 (T9.17) — DoT with two certificate hashes (the first flagged "more").
        let mut raw = vec![0x03];
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.push(0);
        raw.push(0x80 | 32);
        raw.extend_from_slice(&[1u8; 32]);
        raw.push(32);
        raw.extend_from_slice(&[2u8; 32]);
        raw.push(15);
        raw.extend_from_slice(b"dns.example:853");
        assert_eq!(
            parse_stamp(&format!("sdns://{}", b64url(&raw))).unwrap(),
            Stamp::Dot {
                addr: None,
                hostname: "dns.example".into(),
                port: 853,
                quic: false,
                hashes: vec![[1u8; 32], [2u8; 32]],
            }
        );
        // A hash that isn't 32 bytes.
        let mut bad = vec![0x03];
        bad.extend_from_slice(&0u64.to_le_bytes());
        bad.extend_from_slice(&[0, 3, 1, 2, 3, 3]);
        bad.extend_from_slice(b"x.y");
        assert!(parse_stamp(&format!("sdns://{}", b64url(&bad))).is_err());
        assert!(parse_stamp("sdns://AAAA").is_err());
        assert!(parse_stamp("https://x").is_err());
    }

    fn b64url(b: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut s = String::new();
        for c in b.chunks(3) {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                | u32::from(*c.get(2).unwrap_or(&0));
            for i in 0..=c.len() {
                s.push(char::from(
                    T[usize::try_from((n >> (18 - 6 * i)) & 63).unwrap()],
                ));
            }
        }
        s
    }

    /// REQ: UPS-003 — padding round trip and the certificate check (signature, dates).
    #[test]
    fn ups_003_padding_and_certs() {
        let p = pad(b"abc", 256);
        assert_eq!((p.len(), p[3]), (256, 0x80));
        assert_eq!(unpad(p).unwrap(), b"abc");
        assert_eq!(pad(&[1u8; 63], 0).len(), 64);
        assert_eq!(pad(&[1u8; 64], 0).len(), 128);
        let r = server::TestResolver::new(true);
        let vk = r.provider.verifying_key();
        let c = parse_cert(&r.cert, &vk, unix_now()).unwrap();
        assert_eq!(
            (c.construction, c.serial, c.client_magic),
            (Construction::XChaCha20Poly1305, 7, r.client_magic)
        );
        let other = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]).verifying_key();
        assert!(
            parse_cert(&r.cert, &other, unix_now()).is_none(),
            "another provider's key"
        );
        assert!(
            parse_cert(&r.cert, &vk, unix_now() + 2 * 86_400).is_none(),
            "expired"
        );
    }

    // Known answers captured from the `crypto_box` 0.9.1 implementation this code replaced
    // (secret keys and nonces fixed; the message of length n is byte i = 3i + 5 mod 256).
    struct Known {
        secret: &'static str,
        public: &'static str,
        peer_secret: &'static str,
        peer_public: &'static str,
        nonce: &'static str,
        /// (is `XChaCha20`, message length, tag then ciphertext)
        sealed: &'static [(bool, usize, &'static str)],
    }

    const KNOWN: &[Known] = &[
        Known {
            secret: "1211111111111111111111111111111111111111111111111111111111111111",
            public: "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13",
            peer_secret: "222222222222222222222222222222222222222222222222222222222222221f",
            peer_public: "468c513e65c1a9535b1ef586af6391f241f6537127837daf3c1af0dd88081e45",
            nonce: "11181f262d343b424950575e656c737a81888f969da4abb2",
            sealed: &[
                (false, 0, "50fd2f3d4ee1830f06a6853495689345"),
                (false, 1, "55a87d65130624590d20a0496156972570"),
                (
                    false,
                    256,
                    concat!(
                        "fc4b78ea4142f14e229d1c89f9670f9b701b43f6764c6474ee043eead5ed",
                        "d7296476de117841550ab732ee022f234d7ef48f883f20ed9304b8878fa6",
                        "2079daecaca7fe403ce462af3e527854fe98fa621036173910e482d5114d",
                        "0abb937b911e6555c5babcb812222c1b47337e2e4caa31865f470091837a",
                        "7d2db647265e781cd1f1a8d5680428fa631609cf8c2c79006ee49e143697",
                        "c135d3269348485c0e90466145cef0d69dd796e4bcaa8b5318735651a830",
                        "b06e239536677dd9f663c2a24939785295981f898ad0595d6ff488d33417",
                        "0a30406d5d89842c3a88b5746e4441dc26d98b1d7c8db1b52f4fa1d32736",
                        "a28d7bd00d5ebe264a941d4c0b23ca6a09f9912b11681998eb979d369e63",
                        "d56f"
                    ),
                ),
                (true, 0, "c5344b78c74c20cb2873d7712e3d4d49"),
                (true, 1, "c59bff450f7ee8843aca70efc27c113790"),
                (
                    true,
                    256,
                    concat!(
                        "f86c98883502f8d7fcdaf678f6792bbe9015ea3e0e99a476e0d1d250deeb",
                        "45e7a30d8652844f641e98255069f9b056f99b5fce121602fc7b0b5e469c",
                        "1aad463ae781effdfae16f99b7accac3afd922d8bb408bf4fb0218e85f18",
                        "9ae6c5802aafa666cc580170eb842fed9c4911ecde61b95d310373a08b8b",
                        "0b63ec2a40bb5183afbf28bb4316784c56caa4bad3f952e5e2b18d070eb3",
                        "e7657d2290d486a29874a233cd740455eea3f5e8fdf15567513baf7fe053",
                        "0f0bd43acfe2a0f295aa6f64bfccedce437b7ed5de38aad859af0278172a",
                        "bf01feb6b24e934d94dcbf91984eb625be750788e44a5b65e13f85415dc9",
                        "32890ac9e04cb58c76960ed89f8be0c305a254a4db8825df0b957afc78e7",
                        "eea8"
                    ),
                ),
            ],
        },
        Known {
            secret: "7877777777777777777777777777777777777777777777777777777777777777",
            public: "f2e1eb14421ec9d7639e5402497c789953a7c8b3077fbd10460e352a1dfb150c",
            peer_secret: "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a2",
            peer_public: "36fe3d00b99c8427f41c926b4863daf37a7eba19c98baa45cae74b2eac75db56",
            nonce: "777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a1118",
            sealed: &[
                (false, 0, "10347b7d640c8e2f825274350ec6169b"),
                (false, 1, "ec4be55b224fcd264c1412b230e4920843"),
                (
                    false,
                    256,
                    concat!(
                        "7241c9679a5aed0061590ae3a476e10a435b415c8499441672fe08352da1",
                        "d49249e6d246073117bd806eac9cb229cf7e05582801a817dd3450c01f41",
                        "40382e3f08a2d558477e03e0f4ea821bdc410dc0e66a430221b828505782",
                        "319111b358821af10664d529923504d071c1a281204342f8dfca18540e60",
                        "48e282e5d6f20df5f365bcfbe3dc3bb24f914bb2a5ac797181e989c62291",
                        "d9b6f5e20f76170b6a9fe507854cffba23d90ff307cec3a5775530ee15d1",
                        "86a73a62fd98a1beb8b7f650d57dcf9f77706ee7eb1b35649302e94b38f5",
                        "c7acf4d20e9be6396471c48533a8e142e0622f9f25307ab34be746a7e0d9",
                        "3f525e0bc79e0f6510b1549014dfd2d62e00d2166285e8048eb305442bfc",
                        "f009"
                    ),
                ),
                (true, 0, "48d3843563336c3dabc504aa045c6ac9"),
                (true, 1, "eb0894636cf9638ee0969e094e6dbff33f"),
                (
                    true,
                    256,
                    concat!(
                        "2dc28597bbf50e4f3bbe2353f3132e4f3f3b90855c5da24e01f882ec49f0",
                        "0903631ab58afdd5cfda03940a3bec6912c8752ace05e85692fc24b241f1",
                        "c0e90d8098077127038e617e22da536b21551cd097143be2c776f9c5d677",
                        "19c90a1e21e89283aef43ee5ef1d4804589b762f993e29341415cbbff609",
                        "66ddbd3a042890942691bd76944ea8c52e08e443838ed5a33f9a8e47776b",
                        "0780fb9c490a92689b95089f70f40dd79e559eab246790ad3e805a4c3825",
                        "47a370b6341d8737190132219b7d645a6b94da991c67b35e9c3d77ac13aa",
                        "2cd409ee7bb5078959c79e3d721c6ad113df640bc0cad1190d56fd830ae4",
                        "d903823fdcc09cfaa0f5b65cf83c3d2d9ad3c339bdc09ee93efd0a7e8fec",
                        "a787"
                    ),
                ),
            ],
        },
    ];

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    fn arr32(s: &str) -> [u8; 32] {
        unhex(s).try_into().unwrap()
    }

    fn arr24(s: &str) -> [u8; 24] {
        unhex(s).try_into().unwrap()
    }

    fn construction(xchacha: bool) -> Construction {
        if xchacha {
            Construction::XChaCha20Poly1305
        } else {
            Construction::XSalsa20Poly1305
        }
    }

    fn known_message(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| {
                u8::try_from(i & 0xff)
                    .unwrap()
                    .wrapping_mul(3)
                    .wrapping_add(5)
            })
            .collect()
    }

    /// REQ: UPS-003 — the public key derived from a fixed secret is the one `crypto_box` gave.
    #[test]
    fn ups_003_box_public_key_known_answers() {
        for k in KNOWN {
            assert_eq!(
                SecretKey::from_bytes(arr32(k.secret)).public_key(),
                arr32(k.public)
            );
            assert_eq!(
                SecretKey::from_bytes(arr32(k.peer_secret)).public_key(),
                arr32(k.peer_public)
            );
        }
    }

    /// REQ: UPS-003 — sealed output equals `crypto_box` 0.9.1's byte for byte (both
    /// constructions, empty, one-byte and padded-query lengths), and both sides open it.
    #[test]
    fn ups_003_box_known_answers_seal_and_open() {
        for k in KNOWN {
            let ours = SecretKey::from_bytes(arr32(k.secret));
            let theirs = SecretKey::from_bytes(arr32(k.peer_secret));
            let nonce = arr24(k.nonce);
            for (xchacha, len, sealed) in k.sealed {
                let c = construction(*xchacha);
                let mine = box2(c, &arr32(k.peer_public), &ours);
                let msg = known_message(*len);
                let got = mine.seal(&nonce, msg.clone()).unwrap();
                assert_eq!(got, unhex(sealed), "xchacha={xchacha} len={len}");
                assert_eq!(got.len(), TAG + len);
                assert_eq!(mine.open(&nonce, &got).unwrap(), msg);
                let peer = box2(c, &arr32(k.public), &theirs);
                assert_eq!(peer.open(&nonce, &got).unwrap(), msg);
            }
        }
    }

    /// REQ: UPS-003 — a tampered tag or ciphertext, a wrong nonce, a wrong key and a short
    /// input all fail to open.
    #[test]
    fn ups_003_box_rejects_tampered_input() {
        let k = &KNOWN[0];
        let ours = SecretKey::from_bytes(arr32(k.secret));
        let nonce = arr24(k.nonce);
        for xchacha in [false, true] {
            let b = box2(construction(xchacha), &arr32(k.peer_public), &ours);
            let sealed = b.seal(&nonce, known_message(40)).unwrap();
            assert!(b.open(&nonce, &sealed).is_some());
            let mut bad_tag = sealed.clone();
            bad_tag[0] ^= 1;
            assert!(b.open(&nonce, &bad_tag).is_none());
            let mut bad_ct = sealed.clone();
            bad_ct[TAG + 3] ^= 0x80;
            assert!(b.open(&nonce, &bad_ct).is_none());
            let mut other = nonce;
            other[23] ^= 1;
            assert!(b.open(&other, &sealed).is_none());
            assert!(b.open(&nonce, &sealed[..TAG - 1]).is_none());
            assert!(b.open(&nonce, &[]).is_none());
            let stranger = SecretKey::from_bytes([9u8; 32]);
            let wrong = box2(construction(xchacha), &arr32(k.peer_public), &stranger);
            assert!(wrong.open(&nonce, &sealed).is_none());
        }
    }

    /// REQ: UPS-003 — vectors that do not come from this repository: the `crypto_box` crate's
    /// own test vectors (adapted there from PHP Sodium Compat),
    /// Alice to Bob for both constructions.
    #[test]
    fn ups_003_box_published_vectors() {
        const ALICE_SECRET: &str =
            "68f208412d8dd5db9d0c6d18512e86f0ec75665ab841372d57b042b27ef89d4c";
        const ALICE_PUBLIC: &str =
            "ac3a70ba35df3c3fae427a7c72021d68f2c1e044040b75f17313c0c8b5d4241d";
        const BOB_SECRET: &str = "b581fb5ae182a16f603f39270d4e3b95bc008310b727a11dd4e784a0044d461b";
        const BOB_PUBLIC: &str = "e8980c86e032f1eb2975052e8d65bddd15c3b59641174ec9678a53789d92c754";
        const NONCE: &str = "69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37";
        const PLAINTEXT: &str = concat!(
            "be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ffc",
            "e5ecbaaf33bd751a1ac728d45e6c61296cdc3c01233561f41db66cce314adb31",
            "0e3be8250c46f06dceea3a7fa1348057e2f6556ad6b1318a024a838f21af1fde",
            "048977eb48f59ffd4924ca1c60902e52f0a089bc76897040e082f93776384864",
            "5e0705"
        );
        const XSALSA: &str = concat!(
            "c03f27d188ef650cd12936913137bb17ed4c98c2648939e2e1d2e855470a7b8c",
            "632cabfd5ab3b3c2d313dc8c9ecf5da173e1f9c318cdef1dced6d2519e695085",
            "e6b5c401a2bd5331442986c7076d412625497c4cb2fd94c6f103961033b2c930",
            "d7e82e0341f29d3879bd6ab9d881ea3a1f365d634e653c6e171aac7fc1e76934",
            "d23be6f04a54010808dbf0f9bd30f63b68d026"
        );
        const XCHACHA: &str = concat!(
            "0cd5ed093de698c8e410d0d451df2f5283057376b947b9b7392b956e5d675f30",
            "9218acce8cf85f6cf6a9e2e09ef8c5b0f97c661ee21b1b3418be566692634056",
            "a92b4034d5d0cf14c52420a488b7f0da0c5740dfc6b85397d3a8f679e84303e8",
            "d3f8b048abdb2dd79183b0a62683a1bc2a527fc9b82c5ffac4a684bcfeadfdcd",
            "28930b2dbe597f4716a658ccfca5b44049e06c"
        );
        let alice = SecretKey::from_bytes(arr32(ALICE_SECRET));
        let bob = SecretKey::from_bytes(arr32(BOB_SECRET));
        assert_eq!(alice.public_key(), arr32(ALICE_PUBLIC));
        assert_eq!(bob.public_key(), arr32(BOB_PUBLIC));
        let nonce = arr24(NONCE);
        for (xchacha, expected) in [(false, XSALSA), (true, XCHACHA)] {
            let c = construction(xchacha);
            let to_bob = box2(c, &arr32(BOB_PUBLIC), &alice);
            let sealed = to_bob.seal(&nonce, unhex(PLAINTEXT)).unwrap();
            assert_eq!(sealed, unhex(expected), "xchacha={xchacha}");
            let at_bob = box2(c, &arr32(ALICE_PUBLIC), &bob);
            assert_eq!(at_bob.open(&nonce, &sealed).unwrap(), unhex(PLAINTEXT));
        }
    }

    /// REQ: UPS-003 — the `NaCl` paper's `crypto_box` example (Alice and Bob of "Cryptography
    /// in `NaCl`", section 10), copied from the registry: the keys and shared secret from
    /// `x25519-dalek` 3 `tests/x25519_tests.rs` (`rfc7748_diffie_hellman`), the precomputed
    /// key, nonce, plaintext and ciphertext from `crypto_secretbox` 0.1.1 `tests/lib.rs`
    /// (`NaCl`'s `tests/secretbox.c`).
    #[test]
    fn ups_003_box_nacl_paper_vector() {
        const ALICE_SECRET: &str =
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
        const BOB_PUBLIC: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
        const BOB_SECRET: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
        const ALICE_PUBLIC: &str =
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
        const SHARED: &str = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
        const FIRST_KEY: &str = "1b27556473e985d462cd51197a9a46c76009549eac6474f206c4ee0844f68389";
        const NONCE: &str = "69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37";
        const PLAINTEXT: &str = concat!(
            "be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ffc",
            "e5ecbaaf33bd751a1ac728d45e6c61296cdc3c01233561f41db66cce314adb31",
            "0e3be8250c46f06dceea3a7fa1348057e2f6556ad6b1318a024a838f21af1fde",
            "048977eb48f59ffd4924ca1c60902e52f0a089bc76897040e082f93776384864",
            "5e0705"
        );
        const CIPHERTEXT: &str = concat!(
            "f3ffc7703f9400e52a7dfb4b3d3305d98e993b9f48681273c29650ba32fc76ce",
            "48332ea7164d96a4476fb8c531a1186ac0dfc17c98dce87b4da7f011ec48c972",
            "71d2c20f9b928fe2270d6fb863d51738b48eeee314a7cc8ab932164548e526ae",
            "90224368517acfeabd6bb3732bc0e9da99832b61ca01b6de56244a9e88d5f9b3",
            "7973f622a43d14a6599b1f654cb45a74e355a5"
        );
        let alice = SecretKey::from_bytes(arr32(ALICE_SECRET));
        let bob = SecretKey::from_bytes(arr32(BOB_SECRET));
        assert_eq!(alice.public_key(), arr32(ALICE_PUBLIC));
        assert_eq!(bob.public_key(), arr32(BOB_PUBLIC));
        let shared = alice.0.diffie_hellman(&PublicKey::from(arr32(BOB_PUBLIC)));
        assert_eq!(shared.as_bytes(), &arr32(SHARED));
        // The HSalsa20 step on its own: the precomputed key is the paper's first key.
        #[allow(deprecated)] // generic-array 0.14, through crypto_secretbox 0.1 (aead 0.5)
        let first = XSalsa20Poly1305::kdf(
            GenericArray::from_slice(shared.as_bytes()),
            &GenericArray::default(),
        );
        assert_eq!(&first[..], &arr32(FIRST_KEY)[..]);
        let nonce = arr24(NONCE);
        let to_bob = box2(Construction::XSalsa20Poly1305, &arr32(BOB_PUBLIC), &alice);
        let sealed = to_bob.seal(&nonce, unhex(PLAINTEXT)).unwrap();
        assert_eq!(sealed, unhex(CIPHERTEXT));
        let at_bob = box2(Construction::XSalsa20Poly1305, &arr32(ALICE_PUBLIC), &bob);
        assert_eq!(at_bob.open(&nonce, &sealed).unwrap(), unhex(PLAINTEXT));
    }

    /// REQ: UPS-003 — a peer key of low order gives no box, for both constructions and
    /// whatever our secret is (owner decision 2026-11-29, as libsodium).
    #[test]
    fn ups_003_box_rejects_low_order_peer_key() {
        // RFC 7748 section 6.1 and libsodium's blocklist, with the forms whose top bit is set
        // (the bit X25519 ignores) and the values at or above p.
        const LOW_ORDER: [&str; 12] = [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "0100000000000000000000000000000000000000000000000000000000000080",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ];
        for peer in LOW_ORDER {
            for secret in [[0x12u8; 32], [0x78u8; 32], [0xa5u8; 32]] {
                for c in [
                    Construction::XSalsa20Poly1305,
                    Construction::XChaCha20Poly1305,
                ] {
                    assert!(
                        Box2::new(c, &arr32(peer), &SecretKey::from_bytes(secret)).is_none(),
                        "{peer}"
                    );
                }
            }
        }
    }

    /// REQ: UPS-003 — a key with a torsion component that is not of low order is accepted and
    /// gives the same secret as the torsion-free key (the clamped scalar is a multiple of 8),
    /// as with libsodium.
    #[test]
    fn ups_003_box_accepts_torsion_component_key() {
        use curve25519_dalek::constants::EIGHT_TORSION;
        use curve25519_dalek::edwards::EdwardsPoint;
        let k = [0x5au8; 32];
        let honest = EdwardsPoint::mul_base_clamped(k);
        let honest_u = honest.to_montgomery().to_bytes();
        assert_eq!(honest_u, SecretKey::from_bytes(k).public_key());
        let ours = SecretKey::from_bytes([0x21u8; 32]);
        let nonce = [7u8; 24];
        let mut tried = 0;
        for t in &EIGHT_TORSION[1..] {
            let mixed = (honest + t).to_montgomery().to_bytes();
            if mixed == honest_u {
                continue;
            }
            tried += 1;
            for c in [
                Construction::XSalsa20Poly1305,
                Construction::XChaCha20Poly1305,
            ] {
                let plain = Box2::new(c, &honest_u, &ours).unwrap();
                let with_t = Box2::new(c, &mixed, &ours)
                    .expect("a key with a torsion component is accepted");
                let sealed = plain.seal(&nonce, b"hello".to_vec()).unwrap();
                assert_eq!(with_t.open(&nonce, &sealed).unwrap(), b"hello");
            }
        }
        assert!(tried > 0);
    }

    /// REQ: UPS-003 — a certificate whose key is of low order is skipped like an invalid one:
    /// the next valid certificate is used; with none left the error names the key.
    #[test]
    fn ups_003_cert_with_low_order_key_is_not_used() {
        use ed25519_dalek::Signer;
        let provider = ed25519_dalek::SigningKey::from_bytes(&[5u8; 32]);
        let vk = provider.verifying_key();
        let now = unix_now();
        let make = |pk: [u8; 32], serial: u32| {
            let mut signed = Vec::new();
            signed.extend_from_slice(&pk);
            signed.extend_from_slice(&[1u8; 8]);
            signed.extend_from_slice(&serial.to_be_bytes());
            signed.extend_from_slice(&(now - 60).to_be_bytes());
            signed.extend_from_slice(&(now + 86_400).to_be_bytes());
            let mut cert = CERT_MAGIC.to_vec();
            cert.extend_from_slice(&(Construction::XChaCha20Poly1305 as u16).to_be_bytes());
            cert.extend_from_slice(&0u16.to_be_bytes());
            cert.extend_from_slice(&provider.sign(&signed).to_bytes());
            cert.extend(signed);
            cert
        };
        let ours = SecretKey::from_bytes([0x33u8; 32]);
        let good_pk = SecretKey::from_bytes([0x44u8; 32]).public_key();
        let low = make([0u8; 32], 9);
        let good = make(good_pk, 3);
        assert!(
            parse_cert(&low, &vk, now).is_some(),
            "the low one validates"
        );
        let c = best_cert(&[low.clone(), good], &vk, now, &ours).unwrap();
        assert_eq!((c.serial, c.resolver_pk), (3, good_pk));
        assert!(matches!(
            best_cert(&[low], &vk, now, &ours),
            Err(ExchangeError::UnusableKey)
        ));
        assert!(matches!(
            best_cert(&[], &vk, now, &ours),
            Err(ExchangeError::BadResponse)
        ));
    }

    fn test_upstream() -> DnsCrypt {
        test_upstream_at("127.0.0.1:9".parse().unwrap())
    }

    fn test_upstream_at(addr: SocketAddr) -> DnsCrypt {
        let key = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
        DnsCrypt::new(
            addr,
            key.verifying_key().to_bytes(),
            "2.dnscrypt-cert.test",
            None,
        )
        .unwrap()
    }

    /// A certificate that has not expired and is due for a refresh (`refresh_after` is zero).
    fn stale(d: &mut DnsCrypt) {
        d.refresh_after = Duration::ZERO;
        *d.cert.lock() = Some(Cert {
            construction: Construction::XChaCha20Poly1305,
            resolver_pk: [1; 32],
            client_magic: [2; 8],
            serial: 5,
            valid_until: unix_now() + 3600,
            fetched: Instant::now(),
        });
    }

    /// `d.cert(budget)`, failing the test instead of hanging when it does not end.
    async fn cert_within_5s(d: &DnsCrypt, budget: Duration) -> Result<Cert, ExchangeError> {
        tokio::time::timeout(Duration::from_secs(5), d.cert(budget))
            .await
            .expect("the certificate call did not end within 5 s")
    }

    /// REQ: UPS-003 (ADR-1144) — while another query's certificate fetch is under way, a
    /// certificate that is due for a refresh and has not expired is used as it is.
    #[tokio::test]
    async fn ups_003_cert_in_use_while_a_fetch_is_pending() {
        let mut d = test_upstream();
        stale(&mut d);
        let _fetching = d.fetching.lock().await;
        let started = Instant::now();
        let c = cert_within_5s(&d, Duration::from_millis(500))
            .await
            .unwrap();
        assert_eq!(c.serial, 5);
        assert!(started.elapsed() < Duration::from_millis(250));
    }

    /// REQ: UPS-003 (ADR-1144) — with no certificate at all, a query behind a pending fetch gives
    /// up at its own deadline.
    #[tokio::test]
    async fn ups_003_cert_wait_behind_a_pending_fetch_is_bounded() {
        let d = test_upstream();
        let _fetching = d.fetching.lock().await;
        let started = Instant::now();
        let r = cert_within_5s(&d, Duration::from_millis(300)).await;
        assert!(matches!(r, Err(ExchangeError::Timeout)));
        assert!(started.elapsed() < Duration::from_millis(1000));
    }

    /// REQ: UPS-003 (ADR-1144) — a refresh that fails does not fail the query that made it while
    /// the certificate has not expired, and the next query does not repeat the fetch at once.
    #[tokio::test]
    async fn ups_003_cert_failed_refresh_keeps_the_old_certificate() {
        // A server that receives and never answers.
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        silent.set_nonblocking(true).unwrap();
        let mut d = test_upstream_at(silent.local_addr().unwrap());
        stale(&mut d);
        let c = cert_within_5s(&d, Duration::from_millis(200))
            .await
            .unwrap();
        assert_eq!(c.serial, 5);
        let started = Instant::now();
        let c = cert_within_5s(&d, Duration::from_millis(200))
            .await
            .unwrap();
        assert_eq!(c.serial, 5);
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "asked again"
        );
        let mut buf = [0u8; 512];
        let mut asked = 0;
        while silent.recv_from(&mut buf).is_ok() {
            asked += 1;
        }
        assert_eq!(asked, 1, "one fetch, not one per query");
    }

    /// REQ: UPS-003 (ADR-1144) — a waiter that has no time left sends nothing.
    #[tokio::test]
    async fn ups_003_cert_no_time_left_sends_nothing() {
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        silent.set_nonblocking(true).unwrap();
        let d = test_upstream_at(silent.local_addr().unwrap());
        let r = cert_within_5s(&d, Duration::ZERO).await;
        assert!(matches!(r, Err(ExchangeError::Timeout)));
        let mut buf = [0u8; 512];
        assert!(silent.recv_from(&mut buf).is_err());
    }

    /// REQ: UPS-003 (ADR-1144) — the TCP fallback of the certificate fetch is under the same
    /// deadline as the UDP step: a server that answers over UDP with TC set and then holds the
    /// TCP connection open without a word ends the fetch at the deadline, not never.
    #[tokio::test]
    async fn ups_003_cert_tcp_fallback_ends_at_the_deadline() {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let tcp = tokio::net::TcpListener::bind(addr).await.unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, from)) = udp.recv_from(&mut buf).await {
                // The query, answered: QR and TC set.
                buf[2] |= 0x82;
                let _ = udp.send_to(&buf[..n], from).await;
            }
        });
        tokio::spawn(async move {
            // Accepts and keeps the connection, never answering.
            let held = tcp.accept().await;
            tokio::time::sleep(Duration::from_secs(30)).await;
            drop(held);
        });
        let d = test_upstream_at(addr);
        let started = Instant::now();
        let r = tokio::time::timeout(
            Duration::from_secs(5),
            plain_query(
                addr,
                None,
                &d.provider_name,
                rtype::TXT,
                Duration::from_millis(500),
            ),
        )
        .await
        .expect("the fetch did not end within 5 s");
        assert!(matches!(r, Err(ExchangeError::Timeout)), "{r:?}");
        assert!(started.elapsed() < Duration::from_millis(1500));
    }
}
