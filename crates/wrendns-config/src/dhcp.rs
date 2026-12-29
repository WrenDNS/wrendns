// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-008, OPS-905, CLU-903, DSC-919 (T51.3 stage 1, ADR-1132) - `[dhcp]`: the DHCPv4 server's
//! shared configuration. The section is named `[dhcp]` (the choice T51.3 leaves to its builder):
//! `enabled`, the nodes that may serve (`eligible_nodes`), the address pools (`[[dhcp.pool]]`) and the
//! reservations (`[[dhcp.reservation]]`, keyed by MAC, with an optional link to a `[[client]]` by id).
//!
//! It is a shared section: the cluster replicates it, and the pools and reservations made through the
//! API are the managed kinds `dhcp_pool` and `dhcp_reservation` (the files win). This stage stores and
//! validates only: nothing here opens a socket or answers a client. A reservation never changes a
//! client's group and never writes the CMDB (DSC-919).
//!
//! Validation lives here so the file loader, the API and a replica's merge refuse the same tables
//! with the same words.

use std::net::{Ipv4Addr, Ipv6Addr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::Config;
use crate::types::{Cidr, SafeString};

/// Most pools a configuration may hold.
pub const MAX_POOLS: usize = 64;
/// Most reservations a configuration may hold.
pub const MAX_RESERVATIONS: usize = 4096;
/// A lease time: smallest, in seconds (one minute).
pub const LEASE_MIN_SECS: u32 = 60;
/// A lease time: largest, in seconds (30 days).
pub const LEASE_MAX_SECS: u32 = 30 * 86_400;
/// The default lease time, in seconds (one day).
pub const LEASE_DEFAULT_SECS: u32 = 86_400;
/// The maximum client lead time (MCLT): smallest, in seconds (5 minutes).
pub const MCLT_MIN_SECS: u32 = 300;
/// The maximum client lead time: largest, in seconds (24 hours).
pub const MCLT_MAX_SECS: u32 = 86_400;
/// The maximum client lead time: default, in seconds (15 minutes).
pub const MCLT_DEFAULT_SECS: u32 = 900;
/// The listen-only time before the switch-on is offered: smallest and default, in seconds
/// (10 minutes, ADR-1132 point 5).
pub const LISTEN_ONLY_MIN_SECS: u32 = 600;
/// The listen-only time: largest, in seconds (a day).
pub const LISTEN_ONLY_MAX_SECS: u32 = 86_400;

fn d_lease() -> u32 {
    LEASE_DEFAULT_SECS
}
fn d_mclt() -> u32 {
    MCLT_DEFAULT_SECS
}
fn d_listen() -> u32 {
    LISTEN_ONLY_MIN_SECS
}

/// The `[dhcp]` section.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct DhcpConfig {
    /// Allow this cluster's DHCP server to exist. Off by default: with it off no DHCP task starts
    /// and no socket opens. A node that is allowed starts listen-only and serves only after its own
    /// checks pass and an administrator switches it on (a guarded action).
    pub enabled: bool,
    /// The nodes that may serve DHCP, by node name or cluster node ID. Empty means every eligible
    /// non-witness cluster member (or this node when standalone). Serving on a cluster with more
    /// than one eligible node requires at least three voters (ADR-1132 decision 2a, T51.7).
    pub eligible_nodes: Vec<SafeString>,
    /// Address pools.
    pub pool: Vec<DhcpPoolConfig>,
    /// Fixed addresses by MAC.
    pub reservation: Vec<DhcpReservation>,
    /// REQ: OPS-908 (T52.4, ADR-1210) — DHCPv6. Left out while it is at its defaults, so an older
    /// member still reads the section.
    #[serde(skip_serializing_if = "DhcpV6Config::is_default")]
    pub v6: DhcpV6Config,
}

/// The refresh time a device gets when none is set: one day.
pub const V6_REFRESH_DEFAULT_SECS: u32 = 86_400;
/// The shortest refresh time (RFC 8415 section 21.23).
pub const V6_REFRESH_MIN_SECS: u32 = 600;
/// The longest refresh time: one week.
pub const V6_REFRESH_MAX_SECS: u32 = 604_800;

/// REQ: OPS-908 — `[dhcp.v6]`: DHCPv6 on the nodes of `eligible_nodes`. A node listens and records
/// other DHCPv6 servers; it answers with DNS settings only after the guarded switch-on
/// (`[node] dhcp_v6_serve`). It never gives an address or a prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct DhcpV6Config {
    /// Listen for DHCPv6 messages on UDP 547. Off by default: no socket opens. Independent of
    /// `[dhcp] enabled`.
    pub enabled: bool,
    /// REQ: OPS-908 (T52.5) — the DNS servers that devices get, at most 4 IPv6 addresses. Empty: the
    /// answering node's own stable addresses on the device's network.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<Ipv6Addr>,
    /// The search domains that devices get, at most 8.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub search: Vec<SafeString>,
    /// After how many seconds a device asks again: 600 to 604800 (7 days). Default one day.
    #[serde(skip_serializing_if = "is_default_refresh")]
    pub refresh_secs: u32,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's signature
fn is_default_refresh(v: &u32) -> bool {
    *v == V6_REFRESH_DEFAULT_SECS
}

impl Default for DhcpV6Config {
    fn default() -> Self {
        Self {
            enabled: false,
            dns: Vec::new(),
            search: Vec::new(),
            refresh_secs: V6_REFRESH_DEFAULT_SECS,
        }
    }
}

impl DhcpV6Config {
    /// True when a setting of the answers is set, which a member that only listens cannot read.
    pub fn has_answer_settings(&self) -> bool {
        *self
            != Self {
                enabled: self.enabled,
                ..Self::default()
            }
    }

    /// Every problem in the table, as `(path, message)`.
    fn problems(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if self.dns.len() > 4 {
            out.push(("dhcp.v6.dns".into(), "at most 4 DNS servers".into()));
        }
        for (i, a) in self.dns.iter().enumerate() {
            let link_local = a.segments()[0] & 0xffc0 == 0xfe80;
            if a.is_unspecified()
                || a.is_loopback()
                || a.is_multicast()
                || link_local
                || a.to_ipv4_mapped().is_some()
            {
                out.push((
                    format!("dhcp.v6.dns[{i}]"),
                    format!("{a} is not an address that a device can reach: use a unique-local or global IPv6 address"),
                ));
            }
        }
        if self.search.len() > 8 {
            out.push(("dhcp.v6.search".into(), "at most 8 search domains".into()));
        }
        // The list goes in one packet with the rest of the answer.
        if self.search.iter().map(|d| d.len() + 2).sum::<usize>() > 1000 {
            out.push((
                "dhcp.v6.search".into(),
                "at most 1000 characters in all".into(),
            ));
        }
        for (i, d) in self.search.iter().enumerate() {
            if !domain_ok(d.trim()) {
                out.push((format!("dhcp.v6.search[{i}]"), "not a domain name".into()));
            }
        }
        if !(V6_REFRESH_MIN_SECS..=V6_REFRESH_MAX_SECS).contains(&self.refresh_secs) {
            out.push((
                "dhcp.v6.refresh_secs".into(),
                format!("{V6_REFRESH_MIN_SECS} to {V6_REFRESH_MAX_SECS} seconds"),
            ));
        }
        out
    }
    /// True when nothing is set.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

impl DhcpConfig {
    /// True when the section is left at its defaults (it is then not serialized, CLU-010).
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// One address pool (the options of `docs/design/dhcp.md` section 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DhcpPoolConfig {
    /// The pool's name: lowercase letters, digits and hyphens, 1 to 32 characters, unique.
    pub name: SafeString,
    /// The network the pool serves, as an IPv4 CIDR (`192.0.2.0/24`): it gives the subnet mask
    /// (option 1). Prefix 8 to 30.
    pub network: SafeString,
    /// The first address handed out, inside the network.
    pub range_start: Ipv4Addr,
    /// The last address handed out, inside the network, not before `range_start`.
    pub range_end: Ipv4Addr,
    /// The default router (option 3), inside the network. Left out: none is sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router: Option<Ipv4Addr>,
    /// DNS servers (option 6). Empty: the serving nodes' own addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<Ipv4Addr>,
    /// The domain name (option 15). Left out: none is sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<SafeString>,
    /// The domain search list (option 119).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub search: Vec<SafeString>,
    /// NTP servers (option 42).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ntp: Vec<Ipv4Addr>,
    /// The lease time in seconds (option 51): 60 to 2592000 (30 days). Default one day.
    #[serde(default = "d_lease")]
    pub lease_time_secs: u32,
    /// The renewal time T1 in seconds (option 58). Left out: half the lease time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub t1_secs: Option<u32>,
    /// The rebinding time T2 in seconds (option 59). Left out: seven eighths of the lease time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub t2_secs: Option<u32>,
    /// The maximum client lead time in seconds: 300 to 86400. Default 900 (15 minutes).
    #[serde(default = "d_mclt")]
    pub mclt_secs: u32,
    /// The longest lease time this pool gave before the last time it was lowered, in seconds. Set
    /// by the system in the same change that lowers `lease_time_secs` (a lowered value never
    /// forgets what clients may still hold). Left out: never lowered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_lease_time_secs: Option<u32>,
    /// The MCLT before the last time it was lowered, set the same way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_mclt_secs: Option<u32>,
    /// Addresses inside the range that are never handed out: single addresses (`192.0.2.5`) or
    /// ranges (`192.0.2.10-192.0.2.20`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclusions: Vec<SafeString>,
    /// The least time, in seconds, the node listens before the switch-on is offered: 600 to 86400.
    #[serde(default = "d_listen")]
    pub listen_only_min_secs: u32,
    /// REQ: OPS-008 (T51.8; ADR-1132 point 4) — DHCP relay agents (`giaddr`) allowed to forward
    /// requests into this pool: IPv4 addresses (`10.20.0.1`) or IPv4 CIDRs (`10.20.0.0/24`).
    /// Empty: direct LAN pool only. Non-empty: relayed pool matched by `giaddr`, with replies
    /// sent unicast to `giaddr:67` and local-interface checks skipped for this subnet.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_agents: Vec<SafeString>,
    /// REQ: OPS-906 (T52.2, ADR-1210) — network boot: one entry per client type. Only a device that
    /// says it is of that type gets the boot fields; every other device's reply is unchanged.
    /// Empty: no boot fields are sent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub boot: Vec<DhcpBootEntry>,
    /// REQ: OPS-907 (T52.3, ADR-1210) — options for devices of a named vendor class (option 60),
    /// such as access points and phones. No other device's reply changes. Empty: none are sent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vendor: Vec<DhcpVendorEntry>,
}

/// Most vendor entries in a pool.
pub const MAX_VENDOR_ENTRIES: usize = 16;
/// Most sub-options in a vendor entry.
pub const MAX_SUB_OPTIONS: usize = 16;

/// REQ: OPS-907 — what devices of one vendor class are told, as typed values: `controller` or
/// `sub_options` (option 43), `tftp_name` (66) and `tftp_servers` (150); at least one of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DhcpVendorEntry {
    /// The vendor class: matches a device whose option 60 starts with it (case matters; the longest
    /// match wins). 1 to 64 printable ASCII characters. `PXEClient` and `HTTPClient` belong to
    /// `boot`.
    pub class: SafeString,
    /// A UniFi controller's IPv4 address: option 43, sub-option 1. Not with `sub_options`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller: Option<Ipv4Addr>,
    /// The sub-options of option 43, in order: at most 16, 255 bytes in all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sub_options: Vec<DhcpSubOption>,
    /// The TFTP server name (option 66): a host name or an IPv4 address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tftp_name: Option<SafeString>,
    /// The TFTP server addresses (option 150): at most 4.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tftp_servers: Vec<Ipv4Addr>,
}

/// REQ: OPS-907 — one sub-option of option 43: a code and exactly one typed value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DhcpSubOption {
    /// The sub-option's code, 1 to 254. Each at most once in an entry.
    pub code: u8,
    /// IPv4 addresses, 1 to 8.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv4: Vec<Ipv4Addr>,
    /// Text, 1 to 64 printable ASCII characters (spaces allowed inside).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<SafeString>,
    /// A number of one byte.
    #[serde(default, rename = "u8", skip_serializing_if = "Option::is_none")]
    pub u8_value: Option<u8>,
    /// A number of two bytes.
    #[serde(default, rename = "u16", skip_serializing_if = "Option::is_none")]
    pub u16_value: Option<u16>,
    /// A number of four bytes.
    #[serde(default, rename = "u32", skip_serializing_if = "Option::is_none")]
    pub u32_value: Option<u32>,
}

impl DhcpSubOption {
    /// The bytes the value takes on the wire; `None` unless there is exactly one value.
    fn value_len(&self) -> Option<usize> {
        let mut lens = [
            (!self.ipv4.is_empty()).then_some(self.ipv4.len() * 4),
            self.text.as_ref().map(|t| t.as_str().len()),
            self.u8_value.map(|_| 1),
            self.u16_value.map(|_| 2),
            self.u32_value.map(|_| 4),
        ]
        .into_iter()
        .flatten();
        let one = lens.next()?;
        lens.next().is_none().then_some(one)
    }
}

impl DhcpVendorEntry {
    /// Every problem with the entry, as `(field, message)`.
    fn problems(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        let mut err = |f: &str, m: &str| out.push((f.to_owned(), m.to_owned()));
        let printable = |s: &str| s.bytes().all(|b| b == b' ' || b.is_ascii_graphic());
        let class = self.class.as_str();
        if class.trim().is_empty() || class.len() > 64 || !printable(class) {
            err("class", "1 to 64 printable ASCII characters");
        } else if class.starts_with("PXEClient") || class.starts_with("HTTPClient") {
            err("class", "network boot clients have their own list, `boot`");
        }
        let unusable = |a: &Ipv4Addr| a.is_unspecified() || a.is_broadcast() || a.is_multicast();
        if self.controller.as_ref().is_some_and(unusable) {
            err("controller", "not a server's address");
        }
        if self.controller.is_some() && !self.sub_options.is_empty() {
            err(
                "sub_options",
                "write `controller` or `sub_options`, not both",
            );
        }
        if self.controller.is_none()
            && self.sub_options.is_empty()
            && self.tftp_name.is_none()
            && self.tftp_servers.is_empty()
        {
            err("class", "the entry gives no option");
        }
        if let Some(name) = &self.tftp_name
            && !domain_ok(name.as_str())
        {
            err("tftp_name", "a host name or an IPv4 address");
        }
        if self.tftp_servers.len() > 4 || self.tftp_servers.iter().any(unusable) {
            err("tftp_servers", "at most 4 server addresses");
        }
        if self.sub_options.len() > MAX_SUB_OPTIONS {
            err("sub_options", "at most 16 sub-options");
        }
        let mut codes = std::collections::HashSet::new();
        let mut total = 0;
        for (k, o) in self.sub_options.iter().enumerate() {
            let at = format!("sub_options[{k}]");
            if !(1..=254).contains(&o.code) || !codes.insert(o.code) {
                err(&format!("{at}.code"), "1 to 254, each code once");
            }
            let Some(len) = o.value_len() else {
                err(&at, "exactly one of `ipv4`, `text`, `u8`, `u16` and `u32`");
                continue;
            };
            total += len + 2;
            if o.ipv4.len() > 8 {
                err(&format!("{at}.ipv4"), "at most 8 addresses");
            }
            if o.text.as_ref().is_some_and(|t| {
                t.as_str().is_empty() || t.as_str().len() > 64 || !printable(t.as_str())
            }) {
                err(&format!("{at}.text"), "1 to 64 printable ASCII characters");
            }
        }
        if total > 255 {
            err("sub_options", "more than 255 bytes in all");
        }
        out
    }
}

/// REQ: OPS-906 — the kinds of network boot client an entry can answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum DhcpBootClient {
    /// A BIOS PXE ROM.
    Bios,
    /// UEFI PXE, 32-bit x86.
    UefiX86,
    /// UEFI PXE, x64.
    UefiX64,
    /// UEFI PXE, 64-bit ARM.
    UefiArm64,
    /// UEFI HTTP boot, x64.
    HttpX64,
    /// UEFI HTTP boot, 64-bit ARM.
    HttpArm64,
    /// iPXE, on any architecture.
    Ipxe,
}

/// REQ: OPS-906 — what one kind of boot client is told: `server` and `file`, or `url`. WrenDNS
/// serves no boot files itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DhcpBootEntry {
    /// The client type: `bios`, `uefi-x86`, `uefi-x64`, `uefi-arm64`, `http-x64`, `http-arm64` or
    /// `ipxe`. Each at most once in a pool.
    pub client: DhcpBootClient,
    /// The TFTP server's IPv4 address, with `file` (`bios`, the `uefi` types and `ipxe`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<Ipv4Addr>,
    /// The file name on `server`: 1 to 127 printable ASCII characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<SafeString>,
    /// The boot URL instead of `server` and `file` (the `http` types and `ipxe`): `http`, `https`
    /// or, for `ipxe`, `tftp`; at most 255 characters, with no user name or password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<SafeString>,
}

impl DhcpBootEntry {
    /// The first problem with the entry, as `(field, message)`.
    fn problem(&self) -> Option<(&'static str, String)> {
        let http = matches!(
            self.client,
            DhcpBootClient::HttpX64 | DhcpBootClient::HttpArm64
        );
        let ipxe = self.client == DhcpBootClient::Ipxe;
        match (&self.server, &self.file, &self.url) {
            (Some(server), Some(file), None) if !http => {
                if server.is_unspecified()
                    || server.is_broadcast()
                    || server.is_multicast()
                    || server.is_loopback()
                {
                    return Some(("server", format!("{server} is not a server's address")));
                }
                let f = file.as_str();
                (f.is_empty() || f.len() > 127 || !f.bytes().all(|b| b.is_ascii_graphic())).then(
                    || {
                        (
                            "file",
                            "1 to 127 printable ASCII characters without spaces".into(),
                        )
                    },
                )
            }
            (None, None, Some(url)) if http || ipxe => {
                boot_url_problem(url.as_str(), ipxe).map(|m| ("url", m))
            }
            _ if http => Some(("url", "this client type takes `url` alone".into())),
            _ if ipxe => Some(("url", "write `server` and `file`, or `url` alone".into())),
            _ => Some((
                "file",
                "this client type takes `server` and `file`, and no `url`".into(),
            )),
        }
    }
}

/// Why `url` is not a boot URL; `None` when it is one.
fn boot_url_problem(url: &str, tftp: bool) -> Option<String> {
    if url.len() > 255 || !url.bytes().all(|b| b.is_ascii_graphic()) {
        return Some("at most 255 printable ASCII characters without spaces".into());
    }
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .or_else(|| url.strip_prefix("tftp://").filter(|_| tftp));
    let Some(rest) = rest else {
        return Some(if tftp {
            "a URL that begins with http://, https:// or tftp://".into()
        } else {
            "a URL that begins with http:// or https://".into()
        });
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.contains('@') {
        return Some("no user name or password: every device on the network can read it".into());
    }
    if host.is_empty() || host.starts_with(':') {
        return Some("the URL names no server".into());
    }
    None
}

impl DhcpPoolConfig {
    /// The pool's name (the entry's name in the API).
    pub fn name(&self) -> &str {
        self.name.as_str()
    }

    /// Whether this pool serves relayed requests (`giaddr`) rather than a direct local LAN.
    #[must_use]
    pub fn is_relayed(&self) -> bool {
        !self.relay_agents.is_empty()
    }

    /// Parsed `(network_addr, prefix)` entries for [`Self::relay_agents`].
    #[must_use]
    pub fn parsed_relay_agents(&self) -> Vec<(Ipv4Addr, u8)> {
        self.relay_agents
            .iter()
            .filter_map(|s| parse_relay_agent(s.as_str()).ok())
            .collect()
    }

    /// The pool's network, when it parses as an IPv4 CIDR.
    pub fn net(&self) -> Option<(Ipv4Addr, u8)> {
        parse_v4_net(self.network.as_str()).ok()
    }

    /// REQ: OPS-008, OPS-905 (ADR-1132 point 10) - sets the "previous" values in the same change as
    /// a lowered lease time or MCLT. `before` is the pool as it was. A lowered `lease_time_secs`
    /// keeps the longest value ever given (the older previous, or the old lease time) in
    /// `previous_lease_time_secs`; the same for the MCLT. A raise or unrelated edit preserves any
    /// existing previous value (never shortening or dropping it). Returns `true` only when the
    /// lease time or MCLT was actually lowered.
    pub fn record_lowering(&mut self, before: &DhcpPoolConfig) -> bool {
        let mut lowered = false;
        if self.lease_time_secs < before.lease_time_secs {
            let keep = before
                .previous_lease_time_secs
                .unwrap_or(0)
                .max(before.lease_time_secs);
            let new = self.previous_lease_time_secs.unwrap_or(0).max(keep);
            self.previous_lease_time_secs = Some(new);
            lowered = true;
        } else if let Some(prev) = before.previous_lease_time_secs {
            self.previous_lease_time_secs =
                Some(self.previous_lease_time_secs.unwrap_or(0).max(prev));
        }
        if self.mclt_secs < before.mclt_secs {
            let keep = before.previous_mclt_secs.unwrap_or(0).max(before.mclt_secs);
            let new = self.previous_mclt_secs.unwrap_or(0).max(keep);
            self.previous_mclt_secs = Some(new);
            lowered = true;
        } else if let Some(prev) = before.previous_mclt_secs {
            self.previous_mclt_secs = Some(self.previous_mclt_secs.unwrap_or(0).max(prev));
        }
        lowered
    }
}

/// A fixed address for one device, by MAC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DhcpReservation {
    /// The device's MAC, `aa:bb:cc:dd:ee:ff` (stored lowercase). Unique.
    pub mac: SafeString,
    /// The address, inside a pool's network. Unique.
    pub ip: Ipv4Addr,
    /// The host name the device is told (option 12): one DNS label. Left out: the device's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<SafeString>,
    /// The `[[client]]` this reservation belongs to, by its `id`. Only a link for the screens: a
    /// reservation never changes the client's group and never writes the CMDB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<SafeString>,
    /// A note for people, at most 128 characters. Untrusted text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<SafeString>,
}

impl DhcpReservation {
    /// The entry's name in the API: the MAC, lowercase with colons.
    pub fn name(&self) -> String {
        normalize_mac(self.mac.as_str()).unwrap_or_else(|| self.mac.as_str().to_ascii_lowercase())
    }
}

/// A MAC as `aa:bb:cc:dd:ee:ff` (lowercase), from colon- or hyphen-separated hex. `None` when it
/// is not six two-digit hex groups.
pub fn normalize_mac(s: &str) -> Option<String> {
    let parts: Vec<&str> = s.trim().split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = String::with_capacity(17);
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        if i > 0 {
            out.push(':');
        }
        out.push_str(&p.to_ascii_lowercase());
    }
    Some(out)
}

/// Parses `a.b.c.d/p` as an IPv4 network (the host bits cleared), prefix 8 to 30.
pub fn parse_v4_net(s: &str) -> Result<(Ipv4Addr, u8), String> {
    let c = Cidr::parse(s)?;
    let std::net::IpAddr::V4(a) = c.addr else {
        return Err(format!("`{s}` is not an IPv4 network (DHCPv4 only)"));
    };
    if !s.contains('/') {
        return Err(format!(
            "`{s}`: write the network as a CIDR (`192.0.2.0/24`)"
        ));
    }
    if !(8..=30).contains(&c.prefix) {
        return Err(format!("`{s}`: the prefix is 8 to 30"));
    }
    let mask = u32::MAX << (32 - u32::from(c.prefix));
    Ok((Ipv4Addr::from(u32::from(a) & mask), c.prefix))
}

fn in_net(net: (Ipv4Addr, u8), a: Ipv4Addr) -> bool {
    let mask = u32::MAX << (32 - u32::from(net.1));
    u32::from(a) & mask == u32::from(net.0)
}

fn name_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
}

fn domain_ok(d: &str) -> bool {
    let d = d.trim_end_matches('.');
    !d.is_empty()
        && d.len() <= 200
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Parses one exclusion: an address or `first-last`.
pub fn parse_exclusion(s: &str) -> Result<(Ipv4Addr, Ipv4Addr), String> {
    let bad =
        || format!("`{s}`: write an address (`192.0.2.5`) or a range (`192.0.2.10-192.0.2.20`)");
    let (a, b) = match s.trim().split_once('-') {
        Some((a, b)) => (a.trim(), b.trim()),
        None => (s.trim(), s.trim()),
    };
    let a: Ipv4Addr = a.parse().map_err(|_| bad())?;
    let b: Ipv4Addr = b.parse().map_err(|_| bad())?;
    if u32::from(a) > u32::from(b) {
        return Err(format!("`{s}`: the range ends before it starts"));
    }
    Ok((a, b))
}

/// REQ: OPS-008 (T51.8) — parses one `relay_agents` entry: an IPv4 address (`10.20.0.1`) or an
/// IPv4 CIDR (`10.20.0.0/24`, prefix 1..=32), rejecting unspecified, broadcast, and multicast.
pub fn parse_relay_agent(s: &str) -> Result<(Ipv4Addr, u8), String> {
    let t = s.trim();
    let bad = || {
        format!("`{s}`: write an IPv4 address (`10.20.0.1`) or CIDR (`10.20.0.0/24`, /1 to /32)")
    };
    let (ip, prefix) = if let Some((a, p)) = t.split_once('/') {
        let ip: Ipv4Addr = a.trim().parse().map_err(|_| bad())?;
        let prefix: u8 = p.trim().parse().map_err(|_| bad())?;
        if !(1..=32).contains(&prefix) {
            return Err(bad());
        }
        (ip, prefix)
    } else {
        let ip: Ipv4Addr = t.parse().map_err(|_| bad())?;
        (ip, 32)
    };
    if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
        return Err(format!(
            "`{s}`: relay agent cannot be unspecified, broadcast, or multicast"
        ));
    }
    let mask = u32::MAX << (32 - u32::from(prefix));
    let net = Ipv4Addr::from(u32::from(ip) & mask);
    Ok((net, prefix))
}

fn relay_cidrs_overlap(a: (Ipv4Addr, u8), b: (Ipv4Addr, u8)) -> bool {
    let min_p = a.1.min(b.1);
    let mask = u32::MAX << (32 - u32::from(min_p));
    (u32::from(a.0) & mask) == (u32::from(b.0) & mask)
}

/// Policy for a config-file `[node] dhcp_serve = true` (owner Q2 of the T51.3 plan).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileServeFlagPolicy {
    /// Option B (conservative default): file-set `node.dhcp_serve = true` is a validation error;
    /// DHCP serving is enabled only through the guarded `dhcp-serve` entry.
    RejectInFile,
    /// Option A: file-set `node.dhcp_serve = true` is accepted and re-checked by the DHCP thread's
    /// switch-on guard on every start.
    AllowWithGuardRecheck,
}

/// Active policy for file-set `[node] dhcp_serve = true` (owner Q2 Option A, decided 2026-12-05).
pub const FILE_SERVE_FLAG_POLICY: FileServeFlagPolicy = FileServeFlagPolicy::AllowWithGuardRecheck;

/// Checks whether `cfg.node.dhcp_serve` is permitted under `policy`.
#[must_use]
pub fn file_serve_flag_error(cfg: &Config, policy: FileServeFlagPolicy) -> Option<&'static str> {
    if !cfg.node.dhcp_serve {
        return None;
    }
    let from_file = cfg.file_set.iter().any(|k| k == "node.dhcp_serve");
    match (policy, from_file) {
        (FileServeFlagPolicy::RejectInFile, true) => Some(
            "DHCP serving cannot be enabled from the config file: use the guarded DHCP switch-on instead (a node always starts listen-only)",
        ),
        (FileServeFlagPolicy::RejectInFile, false)
        | (FileServeFlagPolicy::AllowWithGuardRecheck, _) => None,
    }
}

/// Every problem in `[dhcp]` and the `dhcp_serve` flag, as `(path, message)` pairs, and the
/// warnings. Each names the bad field.
#[allow(clippy::too_many_lines)] // one pass, one check per field
pub fn problems(cfg: &Config) -> (Vec<(String, String)>, Vec<String>) {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut err = |p: String, m: String| out.push((p, m));
    let dhcp = &cfg.dhcp;
    // REQ: OPS-905, API-901 (T51.3; owner Q2 Option A decided 2026-12-05) - a file-set
    // `node.dhcp_serve = true` is accepted so config files win; the DHCP thread always starts
    // listen-only and re-checks the switch-on guard before serving, raising
    // `wrendns_dhcp_serving_held_back` until the guard passes.
    if let Some(msg) = file_serve_flag_error(cfg, FILE_SERVE_FLAG_POLICY) {
        err("node.dhcp_serve".into(), msg.into());
    }
    // REQ: CLU-903 (T51.7; ADR-1132 decision 2a) — multiple eligible DHCP serving nodes are
    // permitted in configuration; the cluster runtime enforces the >=3 voters rule (refusing a
    // manual pair with no witness).
    let mut elig_seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for (j, n) in dhcp.eligible_nodes.iter().enumerate() {
        let trimmed = n.trim();
        if trimmed.is_empty() || n.len() > 63 {
            err(
                format!("dhcp.eligible_nodes[{j}]"),
                "a node name of 1 to 63 characters".into(),
            );
        } else if !elig_seen.insert(trimmed) {
            err(
                format!("dhcp.eligible_nodes[{j}]"),
                format!("`{trimmed}` is listed twice in dhcp.eligible_nodes"),
            );
        }
    }
    if dhcp.pool.len() > MAX_POOLS {
        err("dhcp.pool".into(), format!("at most {MAX_POOLS} pools"));
    }
    if dhcp.reservation.len() > MAX_RESERVATIONS {
        err(
            "dhcp.reservation".into(),
            format!("at most {MAX_RESERVATIONS} reservations"),
        );
    }
    let mut names: std::collections::HashSet<&str> = std::collections::HashSet::new();
    // (pool index, first, last) of every pool whose range parsed.
    let mut ranges: Vec<(usize, u32, u32)> = Vec::new();
    let mut nets: Vec<(Ipv4Addr, u8)> = Vec::new();
    // (pool index, relay entry index, normalized (net, prefix)) for cross-pool overlap check.
    let mut relays: Vec<(usize, usize, (Ipv4Addr, u8))> = Vec::new();
    for (i, p) in dhcp.pool.iter().enumerate() {
        let at = format!("dhcp.pool[{i}]");
        let name = p.name.as_str();
        if !name_ok(name) {
            err(
                format!("{at}.name"),
                format!(
                    "`{name}` is not a name: lowercase letters, digits and hyphens, 1 to 32 characters, not starting or ending with a hyphen"
                ),
            );
        } else if !names.insert(name) {
            err(format!("{at}.name"), format!("`{name}` is used twice"));
        }
        let net = match parse_v4_net(p.network.as_str()) {
            Ok(n) => {
                nets.push(n);
                Some(n)
            }
            Err(m) => {
                err(format!("{at}.network"), m);
                None
            }
        };
        let (start, end) = (u32::from(p.range_start), u32::from(p.range_end));
        if start > end {
            err(
                format!("{at}.range_end"),
                "the range ends before it starts".into(),
            );
        }
        if let Some(net) = net {
            let mask = u32::MAX << (32 - u32::from(net.1));
            let bcast = u32::from(net.0) | !mask;
            for (f, addr) in [("range_start", p.range_start), ("range_end", p.range_end)] {
                let v = u32::from(addr);
                if !in_net(net, addr) {
                    err(
                        format!("{at}.{f}"),
                        format!("{addr} is outside the network {}", p.network),
                    );
                } else if v == u32::from(net.0) || v == bcast {
                    err(
                        format!("{at}.{f}"),
                        format!("{addr} is the network or broadcast address"),
                    );
                }
            }
            if let Some(r) = p.router {
                let rv = u32::from(r);
                if !in_net(net, r) {
                    err(
                        format!("{at}.router"),
                        format!("{r} is outside the network {}", p.network),
                    );
                } else if rv == u32::from(net.0) || rv == bcast {
                    err(
                        format!("{at}.router"),
                        format!("{r} is the network or broadcast address"),
                    );
                }
            }
            if start <= end && in_net(net, p.range_start) && in_net(net, p.range_end) {
                ranges.push((i, start, end));
            }
        }
        if p.dns.len() > 8 {
            err(format!("{at}.dns"), "at most 8 DNS servers".into());
        }
        if p.ntp.len() > 8 {
            err(format!("{at}.ntp"), "at most 8 NTP servers".into());
        }
        if let Some(dom) = &p.domain
            && !domain_ok(dom.trim())
        {
            err(
                format!("{at}.domain"),
                "a domain name of at most 200 characters, such as home.arpa".into(),
            );
        }
        if p.search.len() > 8 {
            err(format!("{at}.search"), "at most 8 search domains".into());
        }
        for (j, sd) in p.search.iter().enumerate() {
            if !domain_ok(sd.trim()) {
                err(format!("{at}.search[{j}]"), "not a domain name".into());
            }
        }
        if !(LEASE_MIN_SECS..=LEASE_MAX_SECS).contains(&p.lease_time_secs) {
            err(
                format!("{at}.lease_time_secs"),
                format!("from {LEASE_MIN_SECS} to {LEASE_MAX_SECS} seconds (a minute to 30 days)"),
            );
        }
        if !(MCLT_MIN_SECS..=MCLT_MAX_SECS).contains(&p.mclt_secs) {
            err(
                format!("{at}.mclt_secs"),
                format!("from {MCLT_MIN_SECS} to {MCLT_MAX_SECS} seconds (5 minutes to 24 hours)"),
            );
        }
        for (f, v) in [
            ("previous_lease_time_secs", p.previous_lease_time_secs),
            ("previous_mclt_secs", p.previous_mclt_secs),
        ] {
            if let Some(v) = v
                && !(1..=LEASE_MAX_SECS).contains(&v)
            {
                err(
                    format!("{at}.{f}"),
                    format!("from 1 to {LEASE_MAX_SECS} seconds"),
                );
            }
        }
        if !(LISTEN_ONLY_MIN_SECS..=LISTEN_ONLY_MAX_SECS).contains(&p.listen_only_min_secs) {
            err(
                format!("{at}.listen_only_min_secs"),
                format!(
                    "from {LISTEN_ONLY_MIN_SECS} to {LISTEN_ONLY_MAX_SECS} seconds (10 minutes to a day)"
                ),
            );
        }
        if p.t1_secs.is_some() || p.t2_secs.is_some() {
            let lease = p.lease_time_secs;
            let t1v = p.t1_secs.unwrap_or(lease / 2);
            let t2v = p.t2_secs.unwrap_or(lease / 8 * 7);
            if t1v == 0 || t1v >= t2v || t2v >= lease {
                err(
                    format!("{at}.t1_secs"),
                    format!(
                        "T1 must be shorter than T2, and T2 shorter than the lease time ({lease} seconds): got {t1v} and {t2v}"
                    ),
                );
            }
        }
        for (j, x) in p.exclusions.iter().enumerate() {
            match parse_exclusion(x.as_str()) {
                Ok((ex_start, ex_end)) => {
                    let (lo, hi) = (u32::from(ex_start), u32::from(ex_end));
                    if lo < u32::from(p.range_start) || hi > u32::from(p.range_end) {
                        err(
                            format!("{at}.exclusions[{j}]"),
                            format!(
                                "`{x}` is outside the range {}-{}",
                                p.range_start, p.range_end
                            ),
                        );
                    }
                }
                Err(m) => err(format!("{at}.exclusions[{j}]"), m),
            }
        }
        if p.relay_agents.len() > 16 {
            err(
                format!("{at}.relay_agents"),
                "at most 16 relay agents per pool".into(),
            );
        }
        let mut seen_relays: Vec<(Ipv4Addr, u8)> = Vec::new();
        for (j, ra) in p.relay_agents.iter().enumerate() {
            match parse_relay_agent(ra.as_str()) {
                Ok(parsed) => {
                    if seen_relays.contains(&parsed) {
                        err(
                            format!("{at}.relay_agents[{j}]"),
                            format!("`{ra}` is listed twice in relay_agents"),
                        );
                    } else {
                        seen_relays.push(parsed);
                        relays.push((i, j, parsed));
                    }
                }
                Err(m) => err(format!("{at}.relay_agents[{j}]"), m),
            }
        }
    }
    // REQ: OPS-906 - each client type once, so the order of the entries has no meaning.
    for (i, p) in dhcp.pool.iter().enumerate() {
        let mut seen = std::collections::HashSet::new();
        for (j, b) in p.boot.iter().enumerate() {
            let at = format!("dhcp.pool[{i}].boot[{j}]");
            if !seen.insert(b.client) {
                err(
                    format!("{at}.client"),
                    "this client type is listed twice in the pool".into(),
                );
            }
            if let Some((field, m)) = b.problem() {
                err(format!("{at}.{field}"), m);
            }
        }
    }
    // REQ: OPS-907 - each class once; the longest match wins, so the order has no meaning either.
    for (i, p) in dhcp.pool.iter().enumerate() {
        if p.vendor.len() > MAX_VENDOR_ENTRIES {
            err(
                format!("dhcp.pool[{i}].vendor"),
                format!("at most {MAX_VENDOR_ENTRIES} vendor entries per pool"),
            );
        }
        let mut seen = std::collections::HashSet::new();
        for (j, v) in p.vendor.iter().enumerate() {
            let at = format!("dhcp.pool[{i}].vendor[{j}]");
            if !seen.insert(v.class.as_str()) {
                err(
                    format!("{at}.class"),
                    "this class is listed twice in the pool".into(),
                );
            }
            for (field, m) in v.problems() {
                err(format!("{at}.{field}"), m);
            }
        }
    }
    // No two pools share or overlap relay_agents (giaddr must identify a single pool).
    for (idx, (i, _, a)) in relays.iter().enumerate() {
        for (j, rj, b) in &relays[idx + 1..] {
            if i != j && relay_cidrs_overlap(*a, *b) {
                err(
                    format!("dhcp.pool[{j}].relay_agents[{rj}]"),
                    format!(
                        "overlaps relay agent of pool `{}`: each giaddr must match at most one pool",
                        dhcp.pool[*i].name
                    ),
                );
            }
        }
    }
    // No two pools overlap (ranges), the second named with the first.
    for (idx, (i, s1, e1)) in ranges.iter().enumerate() {
        for (j, s2, e2) in &ranges[idx + 1..] {
            if s1 <= e2 && s2 <= e1 {
                err(
                    format!("dhcp.pool[{j}].range_start"),
                    format!(
                        "overlaps pool `{}`: two pools may not give out the same address",
                        dhcp.pool[*i].name
                    ),
                );
            }
        }
    }
    for (p, m) in dhcp.v6.problems() {
        err(p, m);
    }
    // Reservations.
    let mut macs: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut ips: std::collections::HashSet<Ipv4Addr> = std::collections::HashSet::new();
    for (i, r) in dhcp.reservation.iter().enumerate() {
        let at = format!("dhcp.reservation[{i}]");
        match normalize_mac(r.mac.as_str()) {
            None => err(
                format!("{at}.mac"),
                format!("`{}` is not a MAC address (aa:bb:cc:dd:ee:ff)", r.mac),
            ),
            Some(m) => {
                if !macs.insert(m) {
                    err(format!("{at}.mac"), format!("`{}` is used twice", r.mac));
                }
            }
        }
        if !ips.insert(r.ip) {
            err(format!("{at}.ip"), format!("{} is used twice", r.ip));
        }
        if let Some(net) = nets.iter().find(|n| in_net(**n, r.ip)) {
            let mask = u32::MAX << (32 - u32::from(net.1));
            let bcast = u32::from(net.0) | !mask;
            let v = u32::from(r.ip);
            if v == u32::from(net.0) || v == bcast {
                err(
                    format!("{at}.ip"),
                    format!("{} is the network or broadcast address", r.ip),
                );
            }
        } else {
            err(
                format!("{at}.ip"),
                format!("{} is inside no pool's network", r.ip),
            );
        }
        if let Some(h) = &r.hostname {
            let h = h.as_str();
            let ok = !h.is_empty()
                && h.len() <= 63
                && !h.starts_with('-')
                && !h.ends_with('-')
                && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
            if !ok {
                err(
                    format!("{at}.hostname"),
                    "one DNS label: letters, digits and hyphens, 1 to 63 characters".into(),
                );
            }
        }
        if let Some(n) = &r.note
            && n.chars().count() > 128
        {
            err(format!("{at}.note"), "at most 128 characters".into());
        }
        if let Some(c) = &r.client
            && !cfg
                .client
                .iter()
                .any(|k| k.id.as_ref().is_some_and(|id| id.as_str() == c.as_str()))
        {
            warnings.push(format!(
                "dhcp.reservation[{i}].client: no [[client]] has the id `{c}`; the reservation still works"
            ));
        }
    }
    if dhcp.enabled && dhcp.pool.is_empty() {
        warnings
            .push("dhcp.enabled is on and no pool is defined: there is nothing to serve".into());
    }
    (out, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Loader;

    fn load(toml: &str) -> Result<Config, Vec<crate::ConfigError>> {
        Loader::new().toml_str("t", toml).load().map(|l| l.config)
    }

    const POOL: &str = r#"
[dhcp]
enabled = true
[[dhcp.pool]]
name = "lan"
network = "192.0.2.0/24"
range_start = "192.0.2.100"
range_end = "192.0.2.199"
router = "192.0.2.1"
"#;

    #[test]
    fn ops_008_pool_defaults() {
        let c = load(POOL).unwrap();
        let p = &c.dhcp.pool[0];
        assert_eq!(p.lease_time_secs, LEASE_DEFAULT_SECS);
        assert_eq!(p.mclt_secs, MCLT_DEFAULT_SECS);
        assert_eq!(p.listen_only_min_secs, LISTEN_ONLY_MIN_SECS);
        assert!(p.previous_lease_time_secs.is_none());
    }

    #[test]
    fn ops_008_lowering_records_the_previous_values() {
        let c = load(POOL).unwrap();
        let before = c.dhcp.pool[0].clone();
        let mut after = before.clone();
        after.lease_time_secs = 3600;
        after.mclt_secs = 600;
        assert!(after.record_lowering(&before));
        assert_eq!(after.previous_lease_time_secs, Some(LEASE_DEFAULT_SECS));
        assert_eq!(after.previous_mclt_secs, Some(MCLT_DEFAULT_SECS));
        // A second, deeper lowering keeps the longest value ever given.
        let before2 = after.clone();
        let mut again = before2.clone();
        again.lease_time_secs = 1800;
        again.record_lowering(&before2);
        assert_eq!(again.previous_lease_time_secs, Some(LEASE_DEFAULT_SECS));
        // A raise leaves the previous value as it was and does not report a lowering.
        let mut up = before2.clone();
        up.lease_time_secs = 7200;
        assert!(!up.record_lowering(&before2));
        assert_eq!(up.previous_lease_time_secs, Some(LEASE_DEFAULT_SECS));
        // A body that left the previous value out does not drop it or falsely report a lowering.
        let mut bare = before2.clone();
        bare.previous_lease_time_secs = None;
        assert!(!bare.record_lowering(&before2));
        assert_eq!(bare.previous_lease_time_secs, Some(LEASE_DEFAULT_SECS));
    }

    #[test]
    fn ops_008_mac_normalizes() {
        assert_eq!(
            normalize_mac("AA-BB-CC-DD-EE-0F").as_deref(),
            Some("aa:bb:cc:dd:ee:0f")
        );
        assert!(normalize_mac("aa:bb:cc:dd:ee").is_none());
        assert!(normalize_mac("aa:bb:cc:dd:ee:gg").is_none());
    }

    #[test]
    fn ops_008_t51_8_relay_agents_validation() {
        let valid = r#"
[dhcp]
enabled = true
[[dhcp.pool]]
name = "lan"
network = "192.0.2.0/24"
range_start = "192.0.2.100"
range_end = "192.0.2.199"
[[dhcp.pool]]
name = "vlan20"
network = "10.20.0.0/24"
range_start = "10.20.0.100"
range_end = "10.20.0.199"
relay_agents = ["10.20.0.1", "10.20.1.0/24"]
"#;
        let cfg = load(valid).unwrap();
        assert!(!cfg.dhcp.pool[0].is_relayed());
        assert!(cfg.dhcp.pool[1].is_relayed());
        assert_eq!(
            cfg.dhcp.pool[1].parsed_relay_agents(),
            vec![
                (Ipv4Addr::new(10, 20, 0, 1), 32),
                (Ipv4Addr::new(10, 20, 1, 0), 24),
            ]
        );

        // Unspecified / broadcast / multicast / prefix 0 rejected.
        for bad in [
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "10.20.0.0/0",
            "not-an-ip",
        ] {
            let toml = format!(
                r#"
[dhcp]
enabled = true
[[dhcp.pool]]
name = "vlan20"
network = "10.20.0.0/24"
range_start = "10.20.0.100"
range_end = "10.20.0.199"
relay_agents = ["{bad}"]
"#
            );
            let errs = load(&toml).unwrap_err();
            assert!(
                errs.iter().any(|e| e.path.contains("relay_agents")),
                "expected relay_agents error for {bad}, got {errs:?}"
            );
        }

        // Duplicate within the same pool rejected.
        let dup = r#"
[dhcp]
enabled = true
[[dhcp.pool]]
name = "vlan20"
network = "10.20.0.0/24"
range_start = "10.20.0.100"
range_end = "10.20.0.199"
relay_agents = ["10.20.0.1", "10.20.0.1/32"]
"#;
        let errs = load(dup).unwrap_err();
        assert!(errs.iter().any(|e| e.path.contains("relay_agents")));

        // Cross-pool overlap rejected.
        let overlap = r#"
[dhcp]
enabled = true
[[dhcp.pool]]
name = "vlan20"
network = "10.20.0.0/24"
range_start = "10.20.0.100"
range_end = "10.20.0.199"
relay_agents = ["10.20.0.0/24"]
[[dhcp.pool]]
name = "vlan30"
network = "10.30.0.0/24"
range_start = "10.30.0.100"
range_end = "10.30.0.199"
relay_agents = ["10.20.0.1"]
"#;
        let errs = load(overlap).unwrap_err();
        assert!(errs.iter().any(|e| e.path.contains("relay_agents")));
    }

    fn boot_pool(entries: &str) -> Result<Config, Vec<crate::ConfigError>> {
        load(&format!("{POOL}boot = [{entries}]\n"))
    }

    #[test]
    fn ops_906_boot_entries_load_and_default_to_none() {
        assert_eq!(load(POOL).unwrap().dhcp.pool[0].boot, Vec::new());
        // Left out of what is stored, so an older member still reads a pool without entries.
        let text = serde_json::to_string(&load(POOL).unwrap().dhcp.pool[0]).unwrap();
        assert!(!text.contains("boot"));
        let c = boot_pool(
            r#"{ client = "bios", server = "192.0.2.20", file = "undionly.kpxe" },
               { client = "uefi-x86", server = "192.0.2.20", file = "ia32/ipxe.efi" },
               { client = "uefi-x64", server = "192.0.2.20", file = "ipxe.efi" },
               { client = "uefi-arm64", server = "192.0.2.20", file = "arm64.efi" },
               { client = "http-x64", url = "https://boot.example.com/ipxe.efi" },
               { client = "http-arm64", url = "http://192.0.2.20/arm64.efi" },
               { client = "ipxe", url = "tftp://192.0.2.20/menu.ipxe" }"#,
        )
        .unwrap();
        assert_eq!(c.dhcp.pool[0].boot.len(), 7);
    }

    #[test]
    fn ops_906_bad_boot_entries_are_refused_with_the_field() {
        let long = "a".repeat(128);
        for (entry, field) in [
            (r#"client = "bios""#.to_owned(), "file"),
            (r#"client = "bios", server = "192.0.2.20""#.into(), "file"),
            (r#"client = "bios", url = "http://192.0.2.20/a""#.into(), "file"),
            (r#"client = "bios", server = "0.0.0.0", file = "a""#.into(), "server"),
            (r#"client = "bios", server = "224.0.0.1", file = "a""#.into(), "server"),
            (r#"client = "bios", server = "192.0.2.20", file = """#.into(), "file"),
            (r#"client = "bios", server = "192.0.2.20", file = "a b""#.into(), "file"),
            (format!(r#"client = "bios", server = "192.0.2.20", file = "{long}""#), "file"),
            (r#"client = "http-x64", server = "192.0.2.20", file = "a""#.into(), "url"),
            (r#"client = "http-x64", url = "tftp://192.0.2.20/a""#.into(), "url"),
            (r#"client = "http-x64", url = "http:///a""#.into(), "url"),
            (r#"client = "http-x64", url = "http://:80/a""#.into(), "url"),
            (r#"client = "http-x64", url = "http://u:p@192.0.2.20/a""#.into(), "url"),
            (format!(r#"client = "http-x64", url = "http://192.0.2.20/{long}{long}""#), "url"),
            (r#"client = "ipxe", url = "file:///a""#.into(), "url"),
            (
                r#"client = "ipxe", server = "192.0.2.20", file = "a", url = "http://192.0.2.20/a""#.into(),
                "url",
            ),
        ] {
            let errs = boot_pool(&format!("{{ {entry} }}")).unwrap_err();
            let want = format!("dhcp.pool[0].boot[0].{field}");
            assert!(errs.iter().any(|e| e.path == want), "{entry}: {errs:?}");
        }
        let twice = r#"{ client = "bios", server = "192.0.2.20", file = "a" },
                       { client = "bios", server = "192.0.2.20", file = "b" }"#;
        let errs = boot_pool(twice).unwrap_err();
        assert!(errs.iter().any(|e| e.path == "dhcp.pool[0].boot[1].client"));
        // No raw options, and no client type outside the list.
        assert!(boot_pool(r#"{ client = "any", server = "192.0.2.20", file = "a" }"#).is_err());
        assert!(
            boot_pool(r#"{ client = "ipxe", url = "http://192.0.2.20/a", option = 6 }"#).is_err()
        );
    }

    fn vendor_pool(entries: &str) -> Result<Config, Vec<crate::ConfigError>> {
        load(&format!("{POOL}vendor = [{entries}]\n"))
    }

    #[test]
    fn ops_907_vendor_entries_load_and_default_to_none() {
        let text = serde_json::to_string(&load(POOL).unwrap().dhcp.pool[0]).unwrap();
        assert!(!text.contains("vendor"));
        let c = vendor_pool(
            r#"{ class = "ubnt", controller = "192.0.2.30" },
               { class = "examplephone", tftp_name = "provision.example.com", tftp_servers = ["192.0.2.31"] },
               { class = "exampleap", sub_options = [
                 { code = 1, ipv4 = ["192.0.2.31"] }, { code = 2, text = "site a" },
                 { code = 3, u8 = 1 }, { code = 4, u16 = 2 }, { code = 254, u32 = 3 } ] }"#,
        )
        .unwrap();
        assert_eq!(c.dhcp.pool[0].vendor[2].sub_options.len(), 5);
    }

    #[test]
    fn ops_907_bad_vendor_entries_are_refused_with_the_field() {
        let long = "a".repeat(65);
        let full = (1..=4)
            .map(|c| format!(r#"{{ code = {c}, text = "{}" }}"#, &long[..64]))
            .collect::<Vec<_>>()
            .join(", ");
        for (entry, field) in [
            (r#"class = "ubnt""#.to_owned(), "class"),
            (r#"class = "", controller = "192.0.2.30""#.into(), "class"),
            (
                format!(r#"class = "{long}", controller = "192.0.2.30""#),
                "class",
            ),
            (
                r#"class = "PXEClient", controller = "192.0.2.30""#.into(),
                "class",
            ),
            (
                r#"class = "HTTPClient:Arch", controller = "192.0.2.30""#.into(),
                "class",
            ),
            (
                r#"class = "x", controller = "255.255.255.255""#.into(),
                "controller",
            ),
            (
                r#"class = "x", tftp_name = "two words""#.into(),
                "tftp_name",
            ),
            (
                r#"class = "x", controller = "192.0.2.30", sub_options = [{ code = 1, u8 = 1 }]"#
                    .into(),
                "sub_options",
            ),
            (
                r#"class = "x", sub_options = [{ code = 0, u8 = 1 }]"#.into(),
                "sub_options[0].code",
            ),
            (
                r#"class = "x", sub_options = [{ code = 255, u8 = 1 }]"#.into(),
                "sub_options[0].code",
            ),
            (
                r#"class = "x", sub_options = [{ code = 1, u8 = 1 }, { code = 1, u8 = 2 }]"#.into(),
                "sub_options[1].code",
            ),
            (
                r#"class = "x", sub_options = [{ code = 1 }]"#.into(),
                "sub_options[0]",
            ),
            (
                r#"class = "x", sub_options = [{ code = 1, u8 = 1, u16 = 1 }]"#.into(),
                "sub_options[0]",
            ),
            (
                format!(r#"class = "x", sub_options = [{{ code = 1, text = "{long}" }}]"#),
                "sub_options[0].text",
            ),
            (
                format!(r#"class = "x", sub_options = [{full}]"#),
                "sub_options",
            ),
        ] {
            let errs = vendor_pool(&format!("{{ {entry} }}")).unwrap_err();
            let want = format!("dhcp.pool[0].vendor[0].{field}");
            assert!(errs.iter().any(|e| e.path == want), "{entry}: {errs:?}");
        }
        let twice =
            r#"{ class = "x", controller = "192.0.2.30" }, { class = "x", tftp_name = "a" }"#;
        let errs = vendor_pool(twice).unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.path == "dhcp.pool[0].vendor[1].class")
        );
        // No raw bytes and no option number outside the list.
        for raw in [
            r#"hex = "0104""#,
            "option = 6",
            r#"sub_options = [{ code = 1, hex = "01" }]"#,
        ] {
            assert!(vendor_pool(&format!(r#"{{ class = "x", {raw} }}"#)).is_err());
        }
    }
}
