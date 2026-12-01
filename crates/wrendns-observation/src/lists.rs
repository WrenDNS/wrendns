// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.9a; design `docs/design/cmdb-companion.md` section 3.1) — the normalisers'
//! lists, kept as data so a change is a one-line edit here and a row in the table tests.

/// Serials refused as placeholders, compared after normalisation (upper case, A to Z and 0 to 9
/// only), so `To Be Filled By O.E.M.` is `TOBEFILLEDBYOEM` and `N/A` is `NA`. The rules for
/// fewer than 4 characters, one character repeated and all zeros are in the normaliser. One rule
/// for every entry: the whole normalised serial equals the entry (never a prefix, a suffix or a
/// contained word), so `NULL1234` and `12345678901` are real serials. `DEFAULTSTRING`,
/// `NOTSPECIFIED`, `NULL` and `1234567890` were added on the owner's decision of 2026-12-01.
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
    "DEFAULTSTRING",
    "NOTSPECIFIED",
    "NULL",
    "1234567890",
];

/// MAC prefixes refused (normalised, lower hex, compared with `starts_with` on the 12 digits): the
/// shared virtual-router addresses that many devices answer for. `00005e0001xx` is VRRP for IPv4,
/// `00005e0002xx` VRRP for IPv6 and `00000c07acxx` HSRP version 1. All zeros, all ones and the
/// multicast bit are rules in the normaliser.
///
/// Added on the owner's decision of 2026-12-01, from Cisco's documented virtual MAC formats:
/// - `00000c9ff` is HSRP version 2, `0000.0c9f.f000` to `0000.0c9f.ffff`;
/// - `000573a00` is HSRP for IPv6, `0005.73a0.0000` to `0005.73a0.0fff`;
/// - `0007b40001` is GLBP, `0007.b400.0100` to `0007.b400.01ff`, the range the owner gave. Cisco
///   writes the format as `0007.b400.XXYY` (group, then forwarder), so a group above 255 falls
///   outside this range and is not refused (ADR-1118, note (m)).
///
/// A range that stops inside a byte uses a prefix of 9 digits, so the entries differ in length.
pub const REFUSED_MAC_PREFIXES: &[&str] = &[
    "00005e0001",
    "00005e0002",
    "00000c07ac",
    "00000c9ff",
    "000573a00",
    "0007b40001",
];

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
