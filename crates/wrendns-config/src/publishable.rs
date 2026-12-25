// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-915, DSC-917 (ADR-1083 point 3, ADR-1097 point 2) - which addresses may be written to a
//! public DNS zone. Fails closed: a special-purpose block of the IANA registries is refused, and
//! so is every IPv6 address outside global unicast (`2000::/3`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const PRIVATE: &str = "a private address (RFC 1918), which nothing on the internet can reach";
const CGNAT: &str = "a carrier-grade NAT address (100.64.0.0/10): the provider shares it, so nothing from the internet reaches this network through it";
const LOOPBACK: &str = "a loopback address";
const LINK_LOCAL: &str = "a link-local address";
const DOCUMENTATION: &str = "a documentation address";
const RESERVED: &str = "a reserved or special-purpose address";
const MULTICAST: &str = "a multicast address";
const ULA: &str = "a unique local IPv6 address, which is private";
const NOT_GLOBAL: &str = "outside IPv6 global unicast (2000::/3)";

/// The refused IPv4 blocks: address, prefix length, why.
const V4: &[(Ipv4Addr, u8, &str)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8, RESERVED),
    (Ipv4Addr::new(10, 0, 0, 0), 8, PRIVATE),
    (Ipv4Addr::new(100, 64, 0, 0), 10, CGNAT),
    (Ipv4Addr::new(127, 0, 0, 0), 8, LOOPBACK),
    (Ipv4Addr::new(169, 254, 0, 0), 16, LINK_LOCAL),
    (Ipv4Addr::new(172, 16, 0, 0), 12, PRIVATE),
    (Ipv4Addr::new(192, 0, 0, 0), 24, RESERVED),
    (Ipv4Addr::new(192, 0, 2, 0), 24, DOCUMENTATION),
    (Ipv4Addr::new(192, 31, 196, 0), 24, RESERVED),
    (Ipv4Addr::new(192, 52, 193, 0), 24, RESERVED),
    (Ipv4Addr::new(192, 88, 99, 0), 24, RESERVED),
    (Ipv4Addr::new(192, 168, 0, 0), 16, PRIVATE),
    (Ipv4Addr::new(192, 175, 48, 0), 24, RESERVED),
    (Ipv4Addr::new(198, 18, 0, 0), 15, RESERVED),
    (Ipv4Addr::new(198, 51, 100, 0), 24, DOCUMENTATION),
    (Ipv4Addr::new(203, 0, 113, 0), 24, DOCUMENTATION),
    (Ipv4Addr::new(224, 0, 0, 0), 4, MULTICAST),
    (Ipv4Addr::new(240, 0, 0, 0), 4, RESERVED),
];

/// The refused IPv6 blocks inside `2000::/3`.
const V6: &[(Ipv6Addr, u8, &str)] = &[
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23, RESERVED),
    (
        Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0),
        32,
        DOCUMENTATION,
    ),
    // 6to4: an IPv4 address in disguise, and deprecated (RFC 7526).
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16, RESERVED),
    (
        Ipv6Addr::new(0x2620, 0x004f, 0x8000, 0, 0, 0, 0, 0),
        48,
        RESERVED,
    ),
    (
        Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0),
        20,
        DOCUMENTATION,
    ),
];

/// Why `ip` may not be written to a public zone, or `None` when it may. The words never repeat the
/// address, so they can be shown to anyone who may see the panel.
#[must_use]
pub fn unpublishable(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(a) => V4
            .iter()
            .find(|(net, len, _)| (u32::from(a) ^ u32::from(*net)) >> (32 - u32::from(*len)) == 0)
            .map(|(_, _, why)| *why),
        IpAddr::V6(a) => {
            let s = a.segments()[0];
            if a.is_loopback() {
                Some(LOOPBACK)
            } else if s & 0xfe00 == 0xfc00 {
                Some(ULA)
            } else if s & 0xffc0 == 0xfe80 {
                Some(LINK_LOCAL)
            } else if s & 0xe000 != 0x2000 {
                Some(NOT_GLOBAL)
            } else {
                V6.iter()
                    .find(|(net, len, _)| {
                        (u128::from(a) ^ u128::from(*net)) >> (128 - u32::from(*len)) == 0
                    })
                    .map(|(_, _, why)| *why)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ: DSC-915, DSC-917 - the first and last address of every refused block is refused and its
    /// neighbours outside are not (unless another block holds them).
    #[test]
    fn dsc_915_non_public_addresses_are_never_publishable() {
        for (a, says) in [
            ("10.0.0.0", "private"),
            ("10.255.255.255", "private"),
            ("172.16.0.0", "private"),
            ("172.31.255.255", "private"),
            ("192.168.0.0", "private"),
            ("192.168.255.255", "private"),
            ("100.64.0.0", "carrier-grade"),
            ("100.127.255.255", "carrier-grade"),
            ("127.0.0.1", "loopback"),
            ("169.254.1.1", "link-local"),
            ("0.0.0.0", "reserved"),
            ("192.0.0.8", "reserved"),
            ("192.0.2.1", "documentation"),
            ("198.51.100.255", "documentation"),
            ("203.0.113.0", "documentation"),
            ("198.18.0.1", "reserved"),
            ("198.19.255.255", "reserved"),
            ("224.0.0.1", "multicast"),
            ("240.0.0.1", "reserved"),
            ("255.255.255.255", "reserved"),
            ("::", "2000::/3"),
            ("::1", "loopback"),
            ("::ffff:8.8.8.8", "2000::/3"),
            ("64:ff9b::808:808", "2000::/3"),
            ("fc00::1", "private"),
            ("fdff::1", "private"),
            ("fe80::1", "link-local"),
            ("febf::1", "link-local"),
            ("ff02::1", "2000::/3"),
            ("4000::1", "2000::/3"),
            ("2001:db8::1", "documentation"),
            ("2001::1", "reserved"),
            ("2002:808:808::1", "reserved"),
            ("3fff:fff::1", "documentation"),
        ] {
            let why = unpublishable(a.parse().unwrap()).unwrap_or_else(|| panic!("{a} passed"));
            assert!(why.contains(says), "{a}: {why}");
        }
        for a in [
            "8.8.8.8",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.167.255.255",
            "192.169.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "223.255.255.255",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2001:200::1",
        ] {
            assert_eq!(unpublishable(a.parse().unwrap()), None, "{a}");
        }
    }
}
