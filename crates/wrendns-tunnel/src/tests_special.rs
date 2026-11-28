// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (spec/14 §12.2, §14.2, C4) — every row of the generated special-purpose address
//! table, one by one, under the production table and under the test table.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::relay::{AddressTable, Refusal};
use crate::special::{V4, V6};

/// The reasons that have a name of their own, decided before the registry rows (§12.2). Written
/// out here separately from the code under test.
fn dedicated(ip: IpAddr) -> Option<Refusal> {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            if o[0] == 127 {
                Some(Refusal::Loopback)
            } else if o[0] == 169 && o[1] == 254 {
                Some(Refusal::LinkLocal)
            } else if o[0] == 10
                || (o[0] == 172 && o[1] & 0xf0 == 16)
                || (o[0] == 192 && o[1] == 168)
            {
                Some(Refusal::Private)
            } else if o[0] == 100 && o[1] & 0xc0 == 64 {
                Some(Refusal::Shared)
            } else {
                None
            }
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            if v == Ipv6Addr::LOCALHOST {
                Some(Refusal::Loopback)
            } else if s[0] & 0xffc0 == 0xfe80 {
                Some(Refusal::LinkLocal)
            } else if s[0] & 0xfe00 == 0xfc00 {
                Some(Refusal::Private)
            } else {
                None
            }
        }
    }
}

/// The IPv4 address an IPv4-mapped or `64:ff9b::/96` address carries.
fn embedded(v: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = v.segments();
    let v4 = |hi: u16, lo: u16| Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
    if s[..5] == [0; 5] && s[5] == 0xffff {
        Some(v4(s[6], s[7]))
    } else if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0; 4] {
        Some(v4(s[6], s[7]))
    } else {
        None
    }
}

/// The decision the registry gives for `ip`: the most specific row that holds it decides; an address
/// in no row is accepted; multicast is added by the code, since the registries do not list it.
fn expected(ip: IpAddr, production: bool) -> Result<(), Refusal> {
    let ip = match ip {
        IpAddr::V6(v) => embedded(v).map_or(ip, IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    };
    if let Some(r) = dedicated(ip) {
        return Err(r);
    }
    let row = match ip {
        IpAddr::V4(v) => {
            let a = u32::from(v);
            if a >> 28 == 0xe {
                return Err(Refusal::Special);
            }
            V4.iter()
                .filter(|(n, p, _, _)| {
                    u32::from(*p) == 0 || (a >> (32 - u32::from(*p))) == (n >> (32 - u32::from(*p)))
                })
                .max_by_key(|r| r.1)
                .map(|(_, _, g, name)| (*g, *name))
        }
        IpAddr::V6(v) => {
            let a = u128::from(v);
            if a >> 120 == 0xff {
                return Err(Refusal::Special);
            }
            V6.iter()
                .filter(|(n, p, _, _)| (a >> (128 - u32::from(*p))) == (n >> (128 - u32::from(*p))))
                .max_by_key(|r| r.1)
                .map(|(_, _, g, name)| (*g, *name))
        }
    };
    match row {
        Some((false, name)) if !(!production && name.starts_with("Documentation")) => {
            Err(Refusal::Special)
        }
        _ => Ok(()),
    }
}

fn first_last_v4(n: u32, p: u8) -> (Ipv4Addr, Ipv4Addr) {
    let host = u32::MAX.checked_shr(u32::from(p)).unwrap_or(0);
    (Ipv4Addr::from(n), Ipv4Addr::from(n | host))
}

fn first_last_v6(n: u128, p: u8) -> (Ipv6Addr, Ipv6Addr) {
    let host = u128::MAX.checked_shr(u32::from(p)).unwrap_or(0);
    (Ipv6Addr::from(n), Ipv6Addr::from(n | host))
}

// REQ: CLD-901 (§12.2, §14.2, C4) — the table is the 25 IPv4 and 22 IPv6 rows the registries give,
// and for every row the first and the last address of its block get the decision the registry's
// "globally reachable" flag gives (a most-specific row decides, so a reachable exception inside a
// blocked block passes and a blocked row inside a reachable one is refused), the names of §14.2 for
// loopback, link-local, RFC 1918, RFC 4193 and RFC 6598 first; the documentation rows are refused
// in production and let through by the test table, and nothing else differs between the two tables.
#[test]
fn cld_901_every_row_of_the_special_purpose_table_decides_as_its_flag_says() {
    assert_eq!((V4.len(), V6.len()), (25, 22));
    let prod = AddressTable::production(vec![]);
    let test = AddressTable::for_tests(vec![]);
    let mut checked = 0;
    let mut check = |ip: IpAddr, row: &str| {
        assert_eq!(
            prod.check(ip),
            expected(ip, true),
            "production, {row}: {ip}"
        );
        assert_eq!(
            test.check(ip),
            expected(ip, false),
            "test table, {row}: {ip}"
        );
        checked += 1;
    };
    for (n, p, _, name) in V4 {
        let (a, b) = first_last_v4(*n, *p);
        check(IpAddr::V4(a), name);
        check(IpAddr::V4(b), name);
    }
    for (n, p, _, name) in V6 {
        let (a, b) = first_last_v6(*n, *p);
        check(IpAddr::V6(a), name);
        check(IpAddr::V6(b), name);
    }
    assert_eq!(checked, 2 * (25 + 22));
}

// REQ: CLD-901 (§12.2, C4) — the rows that matter by name, with the decision written out: each
// globally reachable exception passes, each of the blocked rows around it and the multicast ranges
// are `special`, and the dedicated names win over the registry.
#[test]
fn cld_901_named_rows_of_the_special_purpose_table() {
    let prod = AddressTable::production(vec![]);
    let ok = |s: &str| assert_eq!(prod.check(s.parse().unwrap()), Ok(()), "{s}");
    let no = |s: &str, r: Refusal| assert_eq!(prod.check(s.parse().unwrap()), Err(r), "{s}");
    // Globally reachable rows inside blocked blocks.
    for s in [
        "192.0.0.9",
        "192.0.0.10",
        "192.31.196.1",
        "192.52.193.1",
        "192.175.48.1",
        "2001:1::1",
        "2001:1::2",
        "2001:1::3",
        "2001:3::1",
        "2001:4:112::1",
        "2001:20::1",
        "2001:30::1",
        "2620:4f:8000::1",
    ] {
        ok(s);
    }
    // Blocked rows.
    for s in [
        "0.0.0.0",
        "192.0.0.1",
        "192.0.0.8",
        "192.0.0.170",
        "192.0.0.171",
        "192.88.99.0",
        "198.18.0.1",
        "198.19.255.255",
        "203.0.113.1",
        "198.51.100.1",
        "192.0.2.1",
        "240.0.0.1",
        "255.255.255.255",
        "224.0.0.1",
        "239.255.255.255",
        "::",
        "100::1",
        "100:0:0:1::1",
        "2001::1",
        "2001:2::1",
        "2001:db8::1",
        "3fff::1",
        "5f00::1",
        "64:ff9b:1::1",
        "ff02::1",
        "ff00::",
    ] {
        if s == "192.88.99.0" {
            // The deprecated 6to4 relay anycast block has no flag in the registry: not a row.
            ok(s);
        } else {
            no(s, Refusal::Special);
        }
    }
    // The dedicated names come first.
    no("127.255.255.255", Refusal::Loopback);
    no("::1", Refusal::Loopback);
    no("169.254.0.0", Refusal::LinkLocal);
    no("fe80::", Refusal::LinkLocal);
    no("febf::1", Refusal::LinkLocal);
    no("10.255.255.255", Refusal::Private);
    no("172.16.0.0", Refusal::Private);
    no("172.31.255.255", Refusal::Private);
    no("192.168.0.0", Refusal::Private);
    no("fc00::", Refusal::Private);
    no("fdff::1", Refusal::Private);
    no("100.64.0.0", Refusal::Shared);
    no("100.127.255.255", Refusal::Shared);
    // Just outside those blocks.
    ok("172.15.255.255");
    ok("172.32.0.0");
    ok("100.63.255.255");
    ok("100.128.0.0");
    ok("11.0.0.0");
    ok("2001:db9::1");
    // IPv4-mapped and NAT64 addresses are judged as the IPv4 address they carry.
    no("::ffff:10.1.2.3", Refusal::Private);
    no("::ffff:127.0.0.1", Refusal::Loopback);
    no("64:ff9b::a01:203", Refusal::Private);
    no("64:ff9b::c000:201", Refusal::Special);
    ok("::ffff:192.31.196.1");
}
