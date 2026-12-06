// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 — a relayed stream's preface (spec/14 §2.3, §6.1, §12.2): the PROXY v2 header the
//! broker writes, its TLVs, the classification of the name and port, and the address sanity
//! rules. Everything here reads untrusted bytes: bounded, no panics, and an error is always one
//! of the counted [`Refusal`] reasons of §11.
//!
//! The node's socket-level PROXY reader (`wrendns-net`) is left alone: it has no destination, no
//! TLVs and different rules (ADR-039). This parser is the tunnel's own.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::special;

/// The 12-byte signature that starts every v2 header.
pub const SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];
/// The most a header's address block and TLVs may take (the cap `wrendns-net` applies, §2.3).
pub const MAX_BODY: usize = 1024;

const TLV_AUTHORITY: u8 = 0x02;
const TLV_UNIQUE_ID: u8 = 0x05;
const TLV_MARKS: u8 = 0xE0;

/// Why a relayed stream is refused (§11 `relay_header_refused{reason}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    Private,
    Loopback,
    LinkLocal,
    Shared,
    Lan,
    Special,
    LocalCommand,
    SniMismatch,
    UnknownName,
    Malformed,
}

impl Refusal {
    /// Every reason, in the fixed set of §11 (the metric's label values).
    pub const ALL: [Refusal; 10] = [
        Refusal::Private,
        Refusal::Loopback,
        Refusal::LinkLocal,
        Refusal::Shared,
        Refusal::Lan,
        Refusal::Special,
        Refusal::LocalCommand,
        Refusal::SniMismatch,
        Refusal::UnknownName,
        Refusal::Malformed,
    ];

    /// The `wrendns-detail` value and the metric label.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::Private => "private",
            Refusal::Loopback => "loopback",
            Refusal::LinkLocal => "link_local",
            Refusal::Shared => "shared",
            Refusal::Lan => "lan",
            Refusal::Special => "special",
            Refusal::LocalCommand => "local_command",
            Refusal::SniMismatch => "sni_mismatch",
            Refusal::UnknownName => "unknown_name",
            Refusal::Malformed => "malformed",
        }
    }
}

/// A parsed header (§2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayHeader {
    /// The caller's address, as the broker's socket saw it.
    pub src: SocketAddr,
    /// The edge address and port the caller reached; the port picks the acceptor.
    pub dst: SocketAddr,
    /// The caller's SNI, in the caller's letter case.
    pub authority: String,
    /// The relay correlation ID.
    pub unique_id: Option<[u8; 16]>,
    /// The broker's marks byte (bit 0: the source equals the tenant's own tunnel address).
    pub marks: u8,
}

impl RelayHeader {
    /// Bit 0 of the marks: a device at home is using the cloud path (§2.3). Reported, never
    /// used to authorize.
    #[must_use]
    pub fn from_tunnel_address(&self) -> bool {
        self.marks & 1 != 0
    }
}

/// Parses a complete header (signature to the last TLV) from `b`. Returns the header; trailing
/// bytes beyond the declared length are not consumed (they are the caller's first bytes).
pub fn parse(b: &[u8]) -> Result<(RelayHeader, usize), Refusal> {
    let head = b.first_chunk::<16>().ok_or(Refusal::Malformed)?;
    let body_len = body_len(head)?;
    let total = 16 + body_len;
    let body = b.get(16..total).ok_or(Refusal::Malformed)?;
    Ok((parse_body(head, body)?, total))
}

/// How many bytes the header takes in all, once its first 16 bytes have arrived (`None` until
/// then). A bad signature, version or length is refused as soon as it can be seen.
pub fn total_len(buf: &[u8]) -> Result<Option<usize>, Refusal> {
    match buf.first_chunk::<16>() {
        Some(head) => Ok(Some(16 + body_len(head)?)),
        None => {
            // Refuse early what can no longer be a header.
            let n = buf.len().min(12);
            if buf[..n] == SIGNATURE[..n] {
                Ok(None)
            } else {
                Err(Refusal::Malformed)
            }
        }
    }
}

/// Checks the 16-byte prefix and returns the length of what follows it.
fn body_len(head: &[u8; 16]) -> Result<usize, Refusal> {
    if head[..12] != SIGNATURE || head[12] >> 4 != 2 {
        return Err(Refusal::Malformed);
    }
    let len = usize::from(u16::from_be_bytes([head[14], head[15]]));
    if len > MAX_BODY {
        return Err(Refusal::Malformed);
    }
    Ok(len)
}

fn parse_body(head: &[u8; 16], body: &[u8]) -> Result<RelayHeader, Refusal> {
    match head[12] & 0x0F {
        0x0 => return Err(Refusal::LocalCommand),
        0x1 => {}
        _ => return Err(Refusal::Malformed),
    }
    let (src, dst, rest) = match head[13] {
        0x11 => {
            let a: &[u8; 12] = body.first_chunk().ok_or(Refusal::Malformed)?;
            (
                SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3])),
                    u16::from_be_bytes([a[8], a[9]]),
                ),
                SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(a[4], a[5], a[6], a[7])),
                    u16::from_be_bytes([a[10], a[11]]),
                ),
                &body[12..],
            )
        }
        0x21 => {
            let a: &[u8; 36] = body.first_chunk().ok_or(Refusal::Malformed)?;
            let ip = |o: usize| {
                let mut x = [0u8; 16];
                x.copy_from_slice(&a[o..o + 16]);
                IpAddr::V6(Ipv6Addr::from(x))
            };
            (
                SocketAddr::new(ip(0), u16::from_be_bytes([a[32], a[33]])),
                SocketAddr::new(ip(16), u16::from_be_bytes([a[34], a[35]])),
                &body[36..],
            )
        }
        // AF_UNSPEC and AF_UNIX: no socket address to fall back to (§2.3).
        f if matches!(f >> 4, 0x0 | 0x3) => return Err(Refusal::LocalCommand),
        _ => return Err(Refusal::Malformed),
    };
    let (mut authority, mut unique_id, mut marks) = (None, None, None);
    let mut t = rest;
    while !t.is_empty() {
        let tlv = t.first_chunk::<3>().ok_or(Refusal::Malformed)?;
        let n = usize::from(u16::from_be_bytes([tlv[1], tlv[2]]));
        let val = t.get(3..3 + n).ok_or(Refusal::Malformed)?;
        match tlv[0] {
            TLV_AUTHORITY => {
                if authority.is_some()
                    || val.is_empty()
                    || val.len() > 253
                    || !val.iter().all(u8::is_ascii_graphic)
                {
                    return Err(Refusal::Malformed);
                }
                authority = Some(String::from_utf8_lossy(val).into_owned());
            }
            TLV_UNIQUE_ID => {
                let v: [u8; 16] = val.try_into().map_err(|_| Refusal::Malformed)?;
                if unique_id.replace(v).is_some() {
                    return Err(Refusal::Malformed);
                }
            }
            TLV_MARKS => {
                if val.len() != 1 || marks.replace(val[0]).is_some() {
                    return Err(Refusal::Malformed);
                }
            }
            _ => {} // skipped, as the node's reader skips them (C2)
        }
        t = &t[3 + n..];
    }
    Ok(RelayHeader {
        src,
        dst,
        authority: authority.ok_or(Refusal::Malformed)?,
        unique_id,
        marks: marks.unwrap_or(0),
    })
}

/// Reads one header from the start of a relayed stream. A stream that ends or errors inside the
/// header is `malformed`.
pub async fn read_header<R: AsyncRead + Unpin>(r: &mut R) -> Result<RelayHeader, Refusal> {
    let mut head = [0u8; 16];
    r.read_exact(&mut head)
        .await
        .map_err(|_| Refusal::Malformed)?;
    let n = body_len(&head)?;
    let mut body = vec![0u8; n];
    r.read_exact(&mut body)
        .await
        .map_err(|_| Refusal::Malformed)?;
    parse_body(&head, &body)
}

/// Builds a header (tests, the fake broker). `tlvs` are written after the address block.
#[must_use]
pub fn encode(src: SocketAddr, dst: SocketAddr, tlvs: &[(u8, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    let fam = match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            body.extend_from_slice(&s.ip().octets());
            body.extend_from_slice(&d.ip().octets());
            0x11
        }
        _ => {
            body.extend_from_slice(&v6(src.ip()).octets());
            body.extend_from_slice(&v6(dst.ip()).octets());
            0x21
        }
    };
    body.extend_from_slice(&src.port().to_be_bytes());
    body.extend_from_slice(&dst.port().to_be_bytes());
    for (t, v) in tlvs {
        body.push(*t);
        body.extend_from_slice(&u16::try_from(v.len()).unwrap_or(u16::MAX).to_be_bytes());
        body.extend_from_slice(v);
    }
    let mut out = SIGNATURE.to_vec();
    out.extend_from_slice(&[0x21, fam]);
    out.extend_from_slice(&u16::try_from(body.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn v6(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(v) => v.to_ipv6_mapped(),
        IpAddr::V6(v) => v,
    }
}

// ---- classification (§6.1) --------------------------------------------------------------

/// Which budget a relayed stream counts against (§7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Budget {
    Dns,
    Ui,
}

/// Which of the node's own acceptors takes the stream (§2.3: the destination port decides).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Acceptor {
    /// Port 853: the DoT acceptor, valid only for a DNS-site name.
    Dot,
    /// Port 443: DoH on the DNS site, the UI, API and MCP on UI names.
    Https,
}

/// The class of a relayed stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Class {
    pub budget: Budget,
    pub acceptor: Acceptor,
}

fn one_label(s: &str) -> bool {
    !s.is_empty() && !s.contains('.')
}

/// Classifies a stream by its SNI and destination port (§6.1, §2.3). `slug` and `suffix` are the
/// node's own binding; names compare ASCII case-insensitively (§2.3).
pub fn classify(
    authority: &str,
    dst_port: u16,
    slug: &str,
    suffix: &str,
) -> Result<Class, Refusal> {
    classify_named(authority, dst_port, slug, suffix, None)
}

/// Like [`classify`], with this node's own name (§6.1, ADR-1117 p61): a `<node>.<slug>.<suffix>`
/// label is served only when it is that name (ASCII case-folded); with no valid name, or another
/// node's, it is `unknown_name`. The node has no name until T36.5's behaviour sets one.
pub fn classify_named(
    authority: &str,
    dst_port: u16,
    slug: &str,
    suffix: &str,
    own_name: Option<&str>,
) -> Result<Class, Refusal> {
    let acceptor = match dst_port {
        853 => Acceptor::Dot,
        443 => Acceptor::Https,
        _ => return Err(Refusal::Malformed),
    };
    let name = authority.to_ascii_lowercase();
    let slug = slug.to_ascii_lowercase();
    let suffix = suffix.to_ascii_lowercase();
    let prefix = name
        .strip_suffix(suffix.as_str())
        .and_then(|p| p.strip_suffix('.'))
        .ok_or(Refusal::UnknownName)?;
    let dns_site = format!("{slug}-dns");
    let (budget, label) = if prefix == dns_site {
        (Budget::Dns, false)
    } else if prefix
        .strip_suffix(dns_site.as_str())
        .and_then(|p| p.strip_suffix('.'))
        .is_some_and(one_label)
    {
        (Budget::Dns, true)
    } else if prefix == slug {
        (Budget::Ui, false)
    } else if prefix
        .strip_suffix(slug.as_str())
        .and_then(|p| p.strip_suffix('.'))
        .is_some_and(|l| {
            one_label(l) && own_name.is_some_and(|n| !n.is_empty() && n.eq_ignore_ascii_case(l))
        })
    {
        (Budget::Ui, false)
    } else {
        return Err(Refusal::UnknownName);
    };
    // 853 only for a DNS-site name; a DoT label name on 443 is refused (§2.3, ADR-1117 p55).
    match (budget, acceptor, label) {
        (Budget::Ui, Acceptor::Dot, _) | (Budget::Dns, Acceptor::Https, true) => {
            Err(Refusal::Malformed)
        }
        _ => Ok(Class { budget, acceptor }),
    }
}

/// The `sni_mismatch` comparison (§2.3): ASCII case-insensitive, nothing else folded.
#[must_use]
pub fn sni_matches(authority: &str, client_hello_sni: &str) -> bool {
    authority.eq_ignore_ascii_case(client_hello_sni)
}

// ---- address sanity (§12.2) -------------------------------------------------------------

/// An address prefix (the tenant's LAN ranges, §12.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    addr: IpAddr,
    prefix: u8,
}

impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl Net {
    /// Parses `a.b.c.d/n` or an IPv6 prefix. A prefix shorter than /8 (IPv4) or /32 (IPv6) is
    /// refused, so a mistyped `0.0.0.0/0` cannot refuse every stream (§12.2).
    pub fn parse(s: &str) -> Result<Net, String> {
        let (a, p) = s.split_once('/').ok_or("expected address/prefix")?;
        let addr: IpAddr = a.parse().map_err(|_| "not an address".to_owned())?;
        let prefix: u8 = p.parse().map_err(|_| "not a prefix length".to_owned())?;
        let (max, min) = if addr.is_ipv4() { (32, 8) } else { (128, 32) };
        if prefix > max {
            return Err("prefix too long".into());
        }
        if prefix < min {
            return Err(format!("prefix shorter than /{min} is refused"));
        }
        Ok(Net { addr, prefix })
    }

    /// Whether `ip` lies inside (same family only).
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => in_prefix(
                u128::from(u32::from(n)),
                u128::from(u32::from(i)),
                self.prefix,
                32,
            ),
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                in_prefix(u128::from(n), u128::from(i), self.prefix, 128)
            }
            _ => false,
        }
    }
}

fn in_prefix(net: u128, ip: u128, prefix: u8, bits: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let shift = u32::from(bits - prefix);
    (net >> shift) == (ip >> shift)
}

/// The address checks, as data (§12.2, §14.2): production refuses the documentation ranges, the
/// fake broker's tests build one without them.
#[derive(Debug, Clone)]
pub struct AddressTable {
    lan: Vec<Net>,
    documentation_ok: bool,
}

impl AddressTable {
    /// The production table; `lan` is the node's interface prefixes plus `[cloud] lan_networks`.
    #[must_use]
    pub fn production(lan: Vec<Net>) -> Self {
        Self {
            lan,
            documentation_ok: false,
        }
    }

    /// The test table: the documentation ranges (RFC 5737, RFC 3849) are allowed, so V1 to V7
    /// can keep using them.
    #[cfg(any(test, feature = "fake-broker"))]
    #[must_use]
    pub fn for_tests(lan: Vec<Net>) -> Self {
        Self {
            lan,
            documentation_ok: true,
        }
    }

    /// Refuses an address a relayed caller cannot honestly have (§12.2).
    pub fn check(&self, ip: IpAddr) -> Result<(), Refusal> {
        let ip = unwrap_embedded(ip);
        match ip {
            IpAddr::V4(v) => {
                let o = v.octets();
                if o[0] == 127 {
                    return Err(Refusal::Loopback);
                }
                if o[0] == 169 && o[1] == 254 {
                    return Err(Refusal::LinkLocal);
                }
                if o[0] == 10
                    || (o[0] == 172 && (16..32).contains(&o[1]))
                    || (o[0] == 192 && o[1] == 168)
                {
                    return Err(Refusal::Private);
                }
                if o[0] == 100 && (64..128).contains(&o[1]) {
                    return Err(Refusal::Shared);
                }
            }
            IpAddr::V6(v) => {
                let s = v.segments();
                if v == Ipv6Addr::LOCALHOST {
                    return Err(Refusal::Loopback);
                }
                if s[0] & 0xffc0 == 0xfe80 {
                    return Err(Refusal::LinkLocal);
                }
                if s[0] & 0xfe00 == 0xfc00 {
                    return Err(Refusal::Private);
                }
            }
        }
        if self.lan.iter().any(|n| n.contains(ip)) {
            return Err(Refusal::Lan);
        }
        if self.special(ip) {
            return Err(Refusal::Special);
        }
        Ok(())
    }

    fn special(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v) => {
                let a = u32::from(v);
                if a >> 28 == 0xE {
                    return true; // multicast 224.0.0.0/4
                }
                self.matches(
                    special::V4
                        .iter()
                        .filter(|(n, p, _, _)| in_prefix(u128::from(*n), u128::from(a), *p, 32))
                        .map(|(_, p, g, name)| (*p, *g, *name)),
                )
            }
            IpAddr::V6(v) => {
                let a = u128::from(v);
                if a >> 120 == 0xff {
                    return true; // multicast ff00::/8
                }
                self.matches(
                    special::V6
                        .iter()
                        .filter(|(n, p, _, _)| in_prefix(*n, a, *p, 128))
                        .map(|(_, p, g, name)| (*p, *g, *name)),
                )
            }
        }
    }

    /// Longest-prefix match: the most specific row decides.
    fn matches<'a>(&self, rows: impl Iterator<Item = (u8, bool, &'a str)>) -> bool {
        match rows.max_by_key(|r| r.0) {
            Some((_, reachable, name)) => {
                !reachable && !(self.documentation_ok && name.starts_with("Documentation"))
            }
            None => false,
        }
    }
}

/// `::ffff:0:0/96` and `64:ff9b::/96` carry an IPv4 address: it is checked by the IPv4 rules.
fn unwrap_embedded(ip: IpAddr) -> IpAddr {
    if let IpAddr::V6(v) = ip {
        let s = v.segments();
        let embedded = |hi: u16, lo: u16| {
            let [a, b] = hi.to_be_bytes();
            let [c, d] = lo.to_be_bytes();
            IpAddr::V4(Ipv4Addr::new(a, b, c, d))
        };
        if s[..5] == [0; 5] && s[5] == 0xffff {
            return embedded(s[6], s[7]);
        }
        if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0; 4] {
            return embedded(s[6], s[7]);
        }
    }
    ip
}

/// The whole admission decision for a parsed header (everything but the ClientHello check): the
/// class by name and port, then the caller's address. Name and port come first, so a bad port is
/// `malformed` under either table (V6).
pub fn admit(
    h: &RelayHeader,
    table: &AddressTable,
    slug: &str,
    suffix: &str,
) -> Result<Class, Refusal> {
    admit_named(h, table, None, slug, suffix)
}

/// Like [`admit`], with this node's own name (`<node>.<slug>.<suffix>`, §6.1, ADR-1117 p61).
pub fn admit_named(
    h: &RelayHeader,
    table: &AddressTable,
    own_name: Option<&str>,
    slug: &str,
    suffix: &str,
) -> Result<Class, Refusal> {
    let class = classify_named(&h.authority, h.dst.port(), slug, suffix, own_name)?;
    table.check(h.src.ip())?;
    Ok(class)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        s.split_whitespace()
            .map(|b| u8::from_str_radix(b, 16).unwrap())
            .collect()
    }

    const V1: &str =
        "0d 0a 0d 0a 00 0d 0a 51 55 49 54 0a 21 11 00 0c cb 00 71 07 c6 33 64 0a c9 3a 03 55";
    const V2: &str = "0d 0a 0d 0a 00 0d 0a 51 55 49 54 0a 21 21 00 24 \
        20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 07 \
        20 01 0d b8 01 00 00 00 00 00 00 00 00 00 00 0a c9 3a 03 55";
    const V3: &str = "0d 0a 0d 0a 00 0d 0a 51 55 49 54 0a 21 11 00 22 cb 00 71 07 c6 33 64 0a c9 3a 01 bb \
        02 00 13 65 78 61 6d 70 6c 65 2e 77 72 65 6e 64 6e 73 2e 6e 65 74";
    const V4: &str = "0d 0a 0d 0a 00 0d 0a 51 55 49 54 0a 20 00 00 00";
    const V5: &str = "0d 0a 0d 0a 00 0d 0a 51 55 49 54 0a 21 11 00 3d cb 00 71 07 c6 33 64 0a c9 3a 03 55 \
        02 00 17 65 78 61 6d 70 6c 65 2d 64 6e 73 2e 77 72 65 6e 64 6e 73 2e 6e 65 74 \
        05 00 10 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f e0 00 01 01";
    const V7: &str = "0d 0a 0d 0a 00 0d 0a 51 55 49 54 0a 21 11 00 22 cb 00 71 07 c6 33 64 0a c9 3a 01 bb \
        02 00 13 45 78 61 6d 70 6c 65 2e 57 72 65 6e 44 4e 53 2e 6e 65 74";

    fn admit_test(b: &[u8]) -> Result<Class, Refusal> {
        let (h, n) = parse(b)?;
        assert_eq!(n, b.len());
        admit(
            &h,
            &AddressTable::for_tests(vec![]),
            "example",
            "wrendns.net",
        )
    }

    // REQ: CLD-901 (§14.1 V1) — no AUTHORITY TLV is malformed.
    #[test]
    fn cld_901_v1_ipv4_without_tlvs_is_refused_malformed() {
        assert_eq!(admit_test(&hex(V1)), Err(Refusal::Malformed));
    }

    // REQ: CLD-901 (§14.1 V2) — the IPv6 address block parses; no TLVs is malformed.
    #[test]
    fn cld_901_v2_ipv6_without_tlvs_is_refused_malformed() {
        assert_eq!(admit_test(&hex(V2)), Err(Refusal::Malformed));
        // The address block alone is the IPv6 layout the reader must parse.
        let mut with = hex(V2);
        let auth = b"example.wrendns.net";
        with.extend_from_slice(&[2, 0, 19]);
        with.extend_from_slice(auth);
        let n = u16::try_from(with.len() - 16).unwrap().to_be_bytes();
        with[14..16].copy_from_slice(&n);
        let (h, _) = parse(&with).unwrap();
        assert_eq!(h.src, "[2001:db8::7]:51514".parse().unwrap());
        assert_eq!(h.dst, "[2001:db8:100::a]:853".parse().unwrap());
    }

    // REQ: CLD-901 (§14.1 V3) — accepted under the test table as the UI budget on HTTPS; refused
    // `special` under the production table.
    #[test]
    fn cld_901_v3_ui_name_accepted_under_test_table_special_in_production() {
        assert_eq!(
            admit_test(&hex(V3)),
            Ok(Class {
                budget: Budget::Ui,
                acceptor: Acceptor::Https
            })
        );
        let (h, _) = parse(&hex(V3)).unwrap();
        assert_eq!(
            admit(
                &h,
                &AddressTable::production(vec![]),
                "example",
                "wrendns.net"
            ),
            Err(Refusal::Special)
        );
        assert_eq!(h.authority, "example.wrendns.net");
        assert_eq!(h.src, "203.0.113.7:51514".parse().unwrap());
        assert_eq!(h.dst, "198.51.100.10:443".parse().unwrap());
    }

    // REQ: CLD-901 (§14.1 V4, §2.3) — LOCAL is refused.
    #[test]
    fn cld_901_v4_local_command_is_refused() {
        assert_eq!(admit_test(&hex(V4)), Err(Refusal::LocalCommand));
        // PROXY with AF_UNSPEC and AF_UNIX too.
        for fam in [0x00u8, 0x31] {
            let mut b = hex(V4);
            b[12] = 0x21;
            b[13] = fam;
            assert_eq!(parse(&b).map(|x| x.1), Err(Refusal::LocalCommand));
        }
    }

    // REQ: CLD-901 (§14.1 V5) — all three TLVs: accepted as DNS over DoT with the correlation ID
    // and the mark; refused `special` in production; a repeated TLV is malformed.
    #[test]
    fn cld_901_v5_all_tlvs_dns_budget_dot_acceptor_mark_set() {
        let (h, _) = parse(&hex(V5)).unwrap();
        assert_eq!(h.authority, "example-dns.wrendns.net");
        assert_eq!(
            h.unique_id,
            Some([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])
        );
        assert!(h.from_tunnel_address());
        assert_eq!(
            admit(
                &h,
                &AddressTable::for_tests(vec![]),
                "example",
                "wrendns.net"
            ),
            Ok(Class {
                budget: Budget::Dns,
                acceptor: Acceptor::Dot
            })
        );
        assert_eq!(
            admit(
                &h,
                &AddressTable::production(vec![]),
                "example",
                "wrendns.net"
            ),
            Err(Refusal::Special)
        );
        // Any of the three TLVs repeated is refused.
        for (t, v) in [
            (TLV_AUTHORITY, &b"example-dns.wrendns.net"[..]),
            (TLV_UNIQUE_ID, &[7u8; 16][..]),
            (TLV_MARKS, &[1u8][..]),
        ] {
            let mut b = hex(V5);
            b.push(t);
            b.extend_from_slice(&u16::try_from(v.len()).unwrap().to_be_bytes());
            b.extend_from_slice(v);
            let n = u16::try_from(b.len() - 16).unwrap().to_be_bytes();
            b[14..16].copy_from_slice(&n);
            assert_eq!(
                parse(&b).map(|x| x.1),
                Err(Refusal::Malformed),
                "TLV {t:#x}"
            );
        }
    }

    // REQ: CLD-901 (§14.1 V6) — the destination port.
    #[test]
    fn cld_901_v6_destination_port_picks_the_acceptor() {
        // V5 with port 8080: malformed under either table.
        let mut b = hex(V5);
        b[26..28].copy_from_slice(&[0x1f, 0x90]);
        let (h, _) = parse(&b).unwrap();
        for t in [
            AddressTable::for_tests(vec![]),
            AddressTable::production(vec![]),
        ] {
            assert_eq!(
                admit(&h, &t, "example", "wrendns.net"),
                Err(Refusal::Malformed)
            );
        }
        // V3 with port 853: a UI name on the DoT port is malformed.
        let mut b = hex(V3);
        b[26..28].copy_from_slice(&[0x03, 0x55]);
        assert_eq!(admit_test(&b), Err(Refusal::Malformed));
        // V3 as given goes to the HTTPS acceptor.
        assert_eq!(admit_test(&hex(V3)).unwrap().acceptor, Acceptor::Https);
    }

    // REQ: CLD-901 (§14.1 V7, §2.3) — a mixed-case SNI is accepted as V3 is, in the caller's case,
    // and the sni_mismatch check folds ASCII case only.
    #[test]
    fn cld_901_v7_mixed_case_sni_is_accepted_like_v3() {
        let (h, _) = parse(&hex(V7)).unwrap();
        assert_eq!(h.authority, "Example.WrenDNS.net");
        assert_eq!(admit_test(&hex(V7)), admit_test(&hex(V3)));
        assert!(sni_matches(&h.authority, "Example.WrenDNS.net"));
        assert!(sni_matches(&h.authority, "example.wrendns.net"));
        assert!(sni_matches(&h.authority, "EXAMPLE.WRENDNS.NET"));
        assert!(!sni_matches(&h.authority, "example.wrendns.org"));
    }

    // REQ: CLD-901 (§2.3, ADR-1117 p55) — a DoT label name is valid on port 853 only.
    #[test]
    fn cld_901_dot_label_name_on_443_is_malformed() {
        let n = "phone.example-dns.wrendns.net";
        assert_eq!(
            classify(n, 853, "example", "wrendns.net"),
            Ok(Class {
                budget: Budget::Dns,
                acceptor: Acceptor::Dot
            })
        );
        assert_eq!(
            classify(n, 443, "example", "wrendns.net"),
            Err(Refusal::Malformed)
        );
        // DoH identifies a device by the key in the path on the DNS site's own name.
        assert_eq!(
            classify("example-dns.wrendns.net", 443, "example", "wrendns.net")
                .unwrap()
                .acceptor,
            Acceptor::Https
        );
    }

    // REQ: CLD-901 (§6.1) — a node name is a UI name; an unknown name is refused.
    #[test]
    fn cld_901_classification_by_name() {
        let c = |n| classify(n, 443, "example", "wrendns.net");
        assert_eq!(c("example.wrendns.net").unwrap().budget, Budget::Ui);
        // A node label is served only for this node's own name (ADR-1117 p61): the node has none.
        assert_eq!(c("pi1.example.wrendns.net"), Err(Refusal::UnknownName));
        let named = |n, own| classify_named(n, 443, "example", "wrendns.net", own);
        let ui = |r: Result<Class, Refusal>| r.map(|c| c.budget);
        assert_eq!(
            ui(named("pi1.example.wrendns.net", Some("pi1"))),
            Ok(Budget::Ui)
        );
        assert_eq!(
            ui(named("PI1.Example.wrendns.net", Some("pi1"))),
            Ok(Budget::Ui)
        );
        assert_eq!(
            ui(named("pi2.example.wrendns.net", Some("pi1"))),
            Err(Refusal::UnknownName)
        );
        assert_eq!(
            ui(named("pi1.example.wrendns.net", None)),
            Err(Refusal::UnknownName)
        );
        assert_eq!(
            ui(named("pi1.example.wrendns.net", Some(""))),
            Err(Refusal::UnknownName)
        );
        assert_eq!(ui(named("example.wrendns.net", None)), Ok(Budget::Ui));
        assert_eq!(c("example-dns.wrendns.net").unwrap().budget, Budget::Dns);
        assert_eq!(c("other.wrendns.net"), Err(Refusal::UnknownName));
        assert_eq!(c("a.b.example.wrendns.net"), Err(Refusal::UnknownName));
        assert_eq!(c("example.wrendns.org"), Err(Refusal::UnknownName));
        assert_eq!(c("wrendns.net"), Err(Refusal::UnknownName));
        assert_eq!(c("notexample.wrendns.net"), Err(Refusal::UnknownName));
    }

    // REQ: CLD-901 (§14.2) — the sanity table, row by row (production table, T36.4 AC 7).
    #[test]
    fn cld_901_header_sanity_table() {
        let t = AddressTable::production(vec![Net::parse("93.184.216.0/24").unwrap()]);
        let rows: &[(&str, Refusal)] = &[
            ("10.1.2.3", Refusal::Private),
            ("172.16.0.1", Refusal::Private),
            ("192.168.1.20", Refusal::Private),
            ("fd12:3456:789a::1", Refusal::Private),
            ("127.0.0.1", Refusal::Loopback),
            ("::1", Refusal::Loopback),
            ("169.254.10.1", Refusal::LinkLocal),
            ("fe80::1", Refusal::LinkLocal),
            ("100.64.0.1", Refusal::Shared),
            ("93.184.216.34", Refusal::Lan),
            ("0.0.0.1", Refusal::Special),
            ("198.18.0.1", Refusal::Special),
            ("224.0.0.251", Refusal::Special),
            ("240.0.0.1", Refusal::Special),
            ("255.255.255.255", Refusal::Special),
            ("ff02::1", Refusal::Special),
            ("203.0.113.7", Refusal::Special),
            ("2001:db8::7", Refusal::Special),
            ("::ffff:192.168.1.20", Refusal::Private),
            ("64:ff9b::c0a8:114", Refusal::Private),
            ("::", Refusal::Special),
            ("192.0.0.1", Refusal::Special),
        ];
        for (a, want) in rows {
            assert_eq!(t.check(a.parse().unwrap()), Err(*want), "{a}");
        }
        // Globally reachable exceptions inside refused blocks, and ordinary public addresses.
        for ok in [
            "192.0.0.9",
            "1.1.1.1",
            "8.8.8.8",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
        ] {
            assert_eq!(t.check(ok.parse().unwrap()), Ok(()), "{ok}");
        }
        // The test table allows the documentation ranges only.
        let tt = AddressTable::for_tests(vec![]);
        for ok in ["203.0.113.7", "198.51.100.1", "192.0.2.1", "2001:db8::7"] {
            assert_eq!(tt.check(ok.parse().unwrap()), Ok(()), "{ok}");
        }
        assert_eq!(
            tt.check("198.18.0.1".parse().unwrap()),
            Err(Refusal::Special)
        );
    }

    // REQ: CLD-901 (§12.2) — `lan_networks` entries shorter than /8 or /32 are refused.
    #[test]
    fn cld_901_lan_network_prefix_floor() {
        assert!(Net::parse("0.0.0.0/0").is_err());
        assert!(Net::parse("10.0.0.0/7").is_err());
        assert!(Net::parse("fd00::/31").is_err());
        assert!(Net::parse("10.0.0.0/8").is_ok());
        assert!(Net::parse("192.168.1.0/33").is_err());
        assert!(Net::parse("nonsense").is_err());
    }

    // REQ: CLD-901 (§12.2) — a public address equal to a LAN client rule's address is accepted;
    // the header's address authorizes nothing (the consumer never matches a rule on it).
    #[test]
    fn cld_901_public_address_is_accepted() {
        let t = AddressTable::production(vec![]);
        assert_eq!(t.check("93.184.216.34".parse().unwrap()), Ok(()));
    }

    // REQ: CLD-901 (§12.2) — random and mutated headers never panic, and what is refused is one
    // of the counted reasons.
    #[test]
    fn cld_901_header_fuzz_never_panics() {
        let mut x: u64 = 0x7e11_a1e5_0000_0001;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let seeds = [hex(V1), hex(V2), hex(V3), hex(V4), hex(V5), hex(V7)];
        let t = AddressTable::production(vec![]);
        for i in 0..20_000usize {
            let mut b = if i % 4 == 0 {
                let n = usize::try_from(next() % 200).unwrap();
                (0..n).map(|_| next().to_le_bytes()[0]).collect::<Vec<u8>>()
            } else {
                seeds[i % seeds.len()].clone()
            };
            for _ in 0..(next() % 4) {
                if b.is_empty() {
                    break;
                }
                let at = usize::try_from(next()).unwrap() % b.len();
                match next() % 3 {
                    0 => b[at] = next().to_le_bytes()[0],
                    1 => b.truncate(at),
                    _ => b.insert(at, next().to_le_bytes()[0]),
                }
            }
            if let Ok((h, n)) = parse(&b) {
                assert!(n <= b.len());
                let _ = admit(&h, &t, "example", "wrendns.net");
            }
        }
    }
}
