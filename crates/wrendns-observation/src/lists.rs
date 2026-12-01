// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.9a; design `docs/design/cmdb-companion.md` section 3.1) — the normalisers'
//! lists, kept as data so a change is a one-line edit here and a row in the table tests.

/// Serials refused as placeholders, compared after normalisation (upper case, A to Z and 0 to 9
/// only), so `To Be Filled By O.E.M.` is `TOBEFILLEDBYOEM` and `N/A` is `NA`. The rules for
/// fewer than 4 characters, one character repeated and all zeros are in the normaliser.
pub const PLACEHOLDER_SERIALS: &[&str] = &[
    "NONE",
    "NA",
    "DEFAULT",
    "UNKNOWN",
    "TOBEFILLEDBYOEM",
    "0123456789",
    "123456789",
    "SYSTEMSERIALNUMBER",
    "CHASSISSERIALNUMBER",
];

/// MAC prefixes refused (normalised, 12 lower hex): the shared virtual-router addresses that many
/// devices answer for. `00005e0001xx` is VRRP for IPv4, `00005e0002xx` VRRP for IPv6 and
/// `00000c07acxx` HSRP version 1. All zeros, all ones and the multicast bit are rules in the
/// normaliser.
pub const REFUSED_MAC_PREFIXES: &[&str] = &["00005e0001", "00005e0002", "00000c07ac"];

/// The `source_system` values of design section 3.1; `external_<name>` is also accepted for a
/// source that is not a WrenDNS node.
pub const SOURCE_SYSTEMS: &[&str] = &[
    "unifi",
    "opnsense",
    "home_assistant",
    "snmp",
    "neighbor",
    "lease",
    "mdns",
    "queries",
    "import",
    "config",
    "cluster",
    "k8s",
    "wrendns_registry",
    "wren_app",
    "manual",
];
