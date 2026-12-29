// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DNS-908 (T40.7, ADR-1202) — DNS cookies (RFC 7873) with the server cookie of RFC 9018:
//! no state per client, no allocation, one SipHash-2-4 per cookie made or checked.

use std::net::IpAddr;

/// A client cookie (RFC 7873 §4.1).
pub const CLIENT_LEN: usize = 8;
/// A client cookie with a server cookie of version 1 after it (RFC 9018 §4).
pub const FULL_LEN: usize = 24;
/// RFC 9018 §4.3: a cookie is good for an hour, and from up to 5 minutes ahead.
const MAX_AGE: u32 = 3600;
const MAX_AHEAD: u32 = 300;

/// What a query's cookie option is worth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cookie {
    /// A length RFC 7873 §5.2.2 answers with FORMERR.
    Malformed,
    /// A client cookie alone.
    ClientOnly,
    /// A server cookie this node (or one with the same secret) gave this client.
    Valid,
    /// A server cookie that is another's, forged, or too old.
    Invalid,
}

/// The secrets server cookies are made and checked with.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Secrets {
    current: [u8; 16],
    /// Still accepted for one period after a rotation (RFC 9018 §5): the secret before, and the
    /// one this node used itself when a shared one took its place.
    previous: [Option<[u8; 16]>; 2],
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secrets(..)")
    }
}

impl Secrets {
    #[must_use]
    pub const fn new(current: [u8; 16], previous: Option<[u8; 16]>) -> Self {
        Self {
            current,
            previous: [previous, None],
        }
    }

    /// `current` in place of the secret in use, which is accepted until the next rotation.
    #[must_use]
    pub const fn rotated(&self, current: [u8; 16]) -> Self {
        Self::new(current, Some(self.current))
    }

    /// The secrets a cluster shares, in place of these: the one in use here until now is accepted
    /// too, until the next change. The same secrets again change nothing.
    #[must_use]
    pub fn shared(&self, current: [u8; 16], previous: [u8; 16]) -> Self {
        if self.current == current && self.previous[0] == Some(previous) {
            return *self;
        }
        Self {
            current,
            previous: [
                Some(previous),
                Some(self.current).filter(|c| *c != current && *c != previous),
            ],
        }
    }

    /// Judges the option `value` of a query from `ip` at `now` (Unix seconds, low 32 bits).
    #[must_use]
    pub fn check(&self, value: &[u8], ip: IpAddr, now: u32) -> Cookie {
        match value.len() {
            CLIENT_LEN => return Cookie::ClientOnly,
            FULL_LEN => {}
            16..=40 => return Cookie::Invalid,
            _ => return Cookie::Malformed,
        }
        let (Some((head, hash)), 1) = (value.split_last_chunk::<8>(), value[8]) else {
            return Cookie::Invalid;
        };
        // RFC 1982: the time is compared as a serial number.
        let at = u32::from_be_bytes([value[12], value[13], value[14], value[15]]);
        let age = now.wrapping_sub(at);
        if age > MAX_AGE && at.wrapping_sub(now) > MAX_AHEAD {
            return Cookie::Invalid;
        }
        let good = |key: &[u8; 16]| same(digest(key, head, ip), *hash);
        if good(&self.current) || self.previous.iter().flatten().any(good) {
            Cookie::Valid
        } else {
            Cookie::Invalid
        }
    }

    /// The option value to answer with: `client`'s cookie and a server cookie made now.
    #[must_use]
    pub fn make(&self, client: [u8; CLIENT_LEN], ip: IpAddr, now: u32) -> [u8; FULL_LEN] {
        let mut v = [0u8; FULL_LEN];
        v[..8].copy_from_slice(&client);
        v[8] = 1; // version; three reserved bytes follow
        v[12..16].copy_from_slice(&now.to_be_bytes());
        let hash = digest(&self.current, &v[..16], ip);
        v[16..].copy_from_slice(&hash);
        v
    }
}

/// Compares without stopping at the first difference.
fn same(a: [u8; 8], b: [u8; 8]) -> bool {
    a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// RFC 9018 §4.4: SipHash-2-4 of client cookie, version, reserved, time and client address.
fn digest(key: &[u8; 16], head: &[u8], ip: IpAddr) -> [u8; 8] {
    let mut data = [0u8; 32];
    data[..16].copy_from_slice(&head[..16]);
    let len = match ip.to_canonical() {
        IpAddr::V4(a) => {
            data[16..20].copy_from_slice(&a.octets());
            20
        }
        IpAddr::V6(a) => {
            data[16..].copy_from_slice(&a.octets());
            32
        }
    };
    let half = |i: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&key[i..i + 8]);
        u64::from_le_bytes(b)
    };
    siphash24(half(0), half(8), &data[..len]).to_le_bytes()
}

/// SipHash-2-4 (Aumasson and Bernstein, 2012).
fn siphash24(k0: u64, k1: u64, data: &[u8]) -> u64 {
    fn round(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    }
    let mut v = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    let absorb = |v: &mut [u64; 4], m: u64| {
        v[3] ^= m;
        round(v);
        round(v);
        v[0] ^= m;
    };
    let (words, rest) = data.as_chunks::<8>();
    for w in words {
        absorb(&mut v, u64::from_le_bytes(*w));
    }
    let mut last = [0u8; 8];
    last[..rest.len()].copy_from_slice(rest);
    #[allow(clippy::cast_possible_truncation)] // the length modulo 256, as defined
    {
        last[7] = data.len() as u8;
    }
    absorb(&mut v, u64::from_le_bytes(last));
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn key(s: &str) -> [u8; 16] {
        hex(s).try_into().unwrap()
    }

    const NOW: u32 = 1_559_731_985;

    /// REQ: DNS-908 — the cookie of RFC 9018 appendix A.1.
    #[test]
    fn dns_908_the_cookie_is_the_rfcs() {
        let s = Secrets::new(key("e5e973e5a6b2a43f48e7dc849e37bfcf"), None);
        let ip = "198.51.100.100".parse().unwrap();
        let client = hex("2464c4abcf10c957").try_into().unwrap();
        let c = s.make(client, ip, NOW);
        assert_eq!(
            c.as_slice(),
            hex("2464c4abcf10c957010000005cf79f111f8130c3eee29480")
        );
        assert_eq!(s.check(&c, ip, NOW + 60), Cookie::Valid);
    }

    /// REQ: DNS-908 — a cookie is good for its client, its secret and its hour only; after a
    /// rotation the previous secret still counts.
    #[test]
    fn dns_908_what_a_cookie_is_worth() {
        let (old, new) = ([1u8; 16], [2u8; 16]);
        let a: IpAddr = "2001:db8::1".parse().unwrap();
        let b: IpAddr = "2001:db8::2".parse().unwrap();
        let s = Secrets::new(old, None);
        let c = s.make([7; 8], a, NOW);
        assert_eq!(s.check(&c, a, NOW), Cookie::Valid);
        assert_eq!(s.check(&c, b, NOW), Cookie::Invalid);
        assert_eq!(s.check(&c, a, NOW + 3600), Cookie::Valid);
        assert_eq!(s.check(&c, a, NOW + 3601), Cookie::Invalid);
        assert_eq!(s.check(&c, a, NOW - 300), Cookie::Valid);
        assert_eq!(s.check(&c, a, NOW - 301), Cookie::Invalid);
        assert_eq!(
            Secrets::new(new, Some(old)).check(&c, a, NOW),
            Cookie::Valid
        );
        assert_eq!(Secrets::new(new, None).check(&c, a, NOW), Cookie::Invalid);
        for i in 0..FULL_LEN {
            let mut bad = c;
            bad[i] ^= 1;
            // The time's low bit moves it by a second, which the hash notices.
            assert_eq!(s.check(&bad, a, NOW), Cookie::Invalid, "byte {i}");
        }
        assert_eq!(s.check(&c[..8], a, NOW), Cookie::ClientOnly);
        for (n, want) in [
            (0, Cookie::Malformed),
            (7, Cookie::Malformed),
            (9, Cookie::Malformed),
            (15, Cookie::Malformed),
            (16, Cookie::Invalid),
            (40, Cookie::Invalid),
            (41, Cookie::Malformed),
        ] {
            assert_eq!(s.check(&vec![1; n], a, NOW), want, "{n}");
        }
        // An IPv4 client on a dual-stack socket is the same client.
        let v4 = s.make([7; 8], "::ffff:192.0.2.1".parse().unwrap(), NOW);
        assert_eq!(
            s.check(&v4, "192.0.2.1".parse().unwrap(), NOW),
            Cookie::Valid
        );
        assert_eq!(format!("{s:?}"), "Secrets(..)");
    }
}
