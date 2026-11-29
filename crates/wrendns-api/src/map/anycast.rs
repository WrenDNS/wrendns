// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-902 - the well-known public anycast resolvers. One address of such a service is
//! answered from many sites, so a country database's single country for it (usually the
//! registry's) is not where the upstream is. The world view does not place these on a country.
//!
//! The addresses and names below are the operators' own published service addresses (their
//! public documentation). The list is short on purpose: add a row to [`ADDRESSES`] or
//! [`HOSTS`] to cover another service. An address not listed here is placed by the database.

use std::net::IpAddr;

/// Published service addresses, IPv4 and IPv6, as text (parsed on use, so a typo fails a test).
pub const ADDRESSES: &[&str] = &[
    // Cloudflare 1.1.1.1
    "1.1.1.1",
    "1.0.0.1",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    // Google Public DNS
    "8.8.8.8",
    "8.8.4.4",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    // Quad9
    "9.9.9.9",
    "149.112.112.112",
    "2620:fe::fe",
    "2620:fe::9",
    // Cisco OpenDNS
    "208.67.222.222",
    "208.67.220.220",
    "2620:119:35::35",
    "2620:119:53::53",
    // AdGuard DNS
    "94.140.14.14",
    "94.140.15.15",
    "2a10:50c0::ad1:ff",
    "2a10:50c0::ad2:ff",
];

/// Published service host names of the same services (lower case, no trailing dot).
pub const HOSTS: &[&str] = &[
    "one.one.one.one",
    "cloudflare-dns.com",
    "dns.cloudflare.com",
    "dns.google",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns.opendns.com",
    "dns.adguard-dns.com",
];

/// True when `ip` is a listed public anycast resolver address.
pub fn is_anycast_addr(ip: IpAddr) -> bool {
    ADDRESSES
        .iter()
        .any(|a| a.parse::<IpAddr>().is_ok_and(|a| a == ip))
}

/// True when `host` is a listed public anycast resolver name (any case, trailing dot allowed).
pub fn is_anycast_host(host: &str) -> bool {
    let h = host.trim_end_matches('.');
    HOSTS.iter().any(|x| x.eq_ignore_ascii_case(h))
}

/// True for an address no country database can place: private, loopback, link-local, unique
/// local, unspecified (a forward zone for local names points at such addresses).
pub fn is_private_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                // 100.64.0.0/10, carrier-grade NAT
                || (a.octets()[0] == 100 && (a.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(a) => {
            let s = a.segments()[0];
            a.is_loopback()
                || a.is_unspecified()
                || (s & 0xfe00) == 0xfc00 // fc00::/7
                || (s & 0xffc0) == 0xfe80 // fe80::/10
        }
    }
}
