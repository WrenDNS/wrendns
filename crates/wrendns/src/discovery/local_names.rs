// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-925 (T44.0, GitHub issue 225) - the node's own DNS names for the inventory: each
//! address a configured local record names. `[[record]]` A, AAAA and PTR entries and the hosts
//! files' lines are read when the configuration is applied (never on the query path), into a map
//! from an address to one name. A PTR wins over an A or AAAA for the same address, then the first
//! name in alphabetical order, so the same configuration gives the same name every time. A
//! wildcard owner names no single address and is left out. The names a node makes for devices
//! itself (DNS-023) are not configured records and are never read here: they can come from the
//! router itself.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use wrendns_config::Config;

/// Configured local names, by address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LocalNames {
    by_ip: HashMap<IpAddr, String>,
}

/// The address a reverse name stands for: `10.1.168.192.in-addr.arpa` or the nibble form under
/// `ip6.arpa`. Anything else (a partial reverse zone, a stray label) is `None`.
pub(crate) fn parse_reverse(name: &str) -> Option<IpAddr> {
    let lower = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(rest) = lower.strip_suffix(".in-addr.arpa") {
        let parts: Vec<u8> = rest
            .split('.')
            .map(str::parse::<u8>)
            .collect::<Result<_, _>>()
            .ok()?;
        let [fourth, third, second, first] = parts.as_slice() else {
            return None;
        };
        return Some(IpAddr::V4(Ipv4Addr::new(*first, *second, *third, *fourth)));
    }
    let rest = lower.strip_suffix(".ip6.arpa")?;
    let nibbles: Vec<u8> = rest
        .split('.')
        .map(|s| {
            (s.len() == 1)
                .then(|| u8::from_str_radix(s, 16).ok())
                .flatten()
        })
        .collect::<Option<_>>()?;
    if nibbles.len() != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for (i, pair) in nibbles.rchunks(2).enumerate() {
        // `rchunks` from the end: the last two nibbles are the first octet, high nibble first.
        let (lo, hi) = (pair.first().copied()?, pair.get(1).copied()?);
        *octets.get_mut(i)? = hi.wrapping_shl(4) | lo;
    }
    Some(IpAddr::V6(Ipv6Addr::from(octets)))
}

fn plain(name: &str) -> String {
    name.trim().trim_end_matches('.').to_owned()
}

impl LocalNames {
    /// Reads `[[record]]` and the hosts files of `[local] hosts_files`. A file that cannot be
    /// read is skipped (the local data's own load reports it).
    pub(crate) fn of(cfg: &Config) -> Self {
        let mut hosts = Vec::new();
        for file in &cfg.local.hosts_files {
            if let Ok(text) = std::fs::read_to_string(file.as_str()) {
                hosts.push(text);
            }
        }
        Self::from_parts(
            cfg.record
                .iter()
                .map(|r| (r.name.as_str(), r.rtype.as_str(), r.value.as_str())),
            hosts.iter().map(String::as_str),
        )
    }

    /// Builds the map from records (`(owner, type, value)`) and hosts-file texts.
    pub(crate) fn from_parts<'a>(
        records: impl IntoIterator<Item = (&'a str, &'a str, &'a str)>,
        hosts: impl IntoIterator<Item = &'a str>,
    ) -> Self {
        let mut ptr: HashMap<IpAddr, Vec<String>> = HashMap::new();
        let mut fwd: HashMap<IpAddr, Vec<String>> = HashMap::new();
        for (owner, rtype, value) in records {
            let owner = owner.trim();
            match rtype.trim().to_ascii_uppercase().as_str() {
                "A" | "AAAA" if !owner.starts_with('*') => {
                    if let Ok(ip) = value.trim().parse::<IpAddr>() {
                        fwd.entry(ip).or_default().push(plain(owner));
                    }
                }
                "PTR" => {
                    if let Some(ip) = parse_reverse(owner) {
                        ptr.entry(ip).or_default().push(plain(value));
                    }
                }
                _ => {}
            }
        }
        for text in hosts {
            for line in text.lines() {
                let line = line.split('#').next().unwrap_or("").trim();
                let mut tok = line.split_whitespace();
                let Some(Ok(ip)) = tok.next().map(str::parse::<IpAddr>) else {
                    continue;
                };
                if ip.is_unspecified() || ip.is_loopback() {
                    continue;
                }
                for host in tok.filter(|h| !h.starts_with('*')) {
                    fwd.entry(ip).or_default().push(plain(host));
                }
            }
        }
        let mut by_ip = HashMap::new();
        for (ip, mut names) in fwd {
            names.retain(|n| !n.is_empty());
            names.sort();
            if let Some(n) = names.into_iter().next() {
                by_ip.insert(ip, n);
            }
        }
        for (ip, mut names) in ptr {
            names.retain(|n| !n.is_empty());
            names.sort();
            if let Some(n) = names.into_iter().next() {
                by_ip.insert(ip, n);
            }
        }
        Self { by_ip }
    }

    /// The configured name of `ip`, if any.
    pub(crate) fn get(&self, ip: IpAddr) -> Option<String> {
        self.by_ip.get(&ip).cloned()
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// REQ: DSC-925 - a PTR beats an A for the same address; hosts lines count; a wildcard owner,
    /// a loopback line and a blocklist-style line name nothing.
    #[test]
    fn dsc_925_local_names_from_records_and_hosts() {
        let n = LocalNames::from_parts(
            [
                ("nas.home.arpa", "A", "192.0.2.10"),
                ("10.2.0.192.in-addr.arpa", "PTR", "storage.home.arpa."),
                ("printer.home.arpa", "A", "192.0.2.20"),
                ("*.lab.home.arpa", "A", "192.0.2.30"),
                ("files.home.arpa", "CNAME", "nas.home.arpa"),
                ("tv.home.arpa", "AAAA", "2001:db8::5"),
            ],
            [
                "192.0.2.40 laptop laptop.home.arpa # a comment\n127.0.0.1 localhost\n0.0.0.0 ads.example\n",
            ],
        );
        assert_eq!(
            n.get(ip("192.0.2.10")).as_deref(),
            Some("storage.home.arpa")
        );
        assert_eq!(
            n.get(ip("192.0.2.20")).as_deref(),
            Some("printer.home.arpa")
        );
        assert_eq!(n.get(ip("192.0.2.30")), None, "a wildcard names no address");
        assert_eq!(n.get(ip("192.0.2.40")).as_deref(), Some("laptop"));
        assert_eq!(n.get(ip("2001:db8::5")).as_deref(), Some("tv.home.arpa"));
        assert_eq!(n.get(ip("127.0.0.1")), None);
        assert_eq!(n.get(ip("0.0.0.0")), None);
    }

    #[test]
    fn dsc_925_parse_reverse_names() {
        assert_eq!(
            parse_reverse("10.2.0.192.in-addr.arpa."),
            Some(ip("192.0.2.10"))
        );
        let a: Ipv6Addr = "2001:db8::5".parse().unwrap();
        let mut v6 = String::new();
        for b in a.octets().iter().rev() {
            let _ = write!(v6, "{:x}.{:x}.", b & 0xF, b >> 4);
        }
        v6.push_str("ip6.arpa");
        assert_eq!(parse_reverse(&v6), Some(ip("2001:db8::5")));
        assert_eq!(parse_reverse("2.0.192.in-addr.arpa"), None);
        assert_eq!(parse_reverse("nas.home.arpa"), None);
    }
}
