// SPDX-License-Identifier: AGPL-3.0-or-later
//! Vendor options: the typed values of an entry for one vendor class, and option 43's encoding.
//!
//! REQ: OPS-907 (T52.3, ADR-1210; `docs/design/dhcp-options-and-v6.md` section 4). Only options 43,
//! 66 and 150 can be written, so no entry can replace an address, a lease time or a DNS server.

use std::net::Ipv4Addr;

/// The most option 43 takes: one option, never split.
pub const MAX_VENDOR_LEN: usize = 255;

/// The typed value of one sub-option of option 43.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubValue {
    /// IPv4 addresses, four bytes each.
    Ipv4(Vec<Ipv4Addr>),
    /// ASCII text without a closing zero.
    Text(String),
    /// One byte.
    U8(u8),
    /// Two bytes, network order.
    U16(u16),
    /// Four bytes, network order.
    U32(u32),
}

/// What a client of one vendor class is told.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VendorReply {
    /// Option 43, already encoded by [`encode_sub_options`]; empty: not sent.
    pub sub_options: Vec<u8>,
    /// The TFTP server name (option 66).
    pub tftp_name: Option<String>,
    /// The TFTP server addresses (option 150).
    pub tftp_servers: Vec<Ipv4Addr>,
}

/// Option 43 as code, length, value for each sub-option (RFC 2132 section 8.4), in order. `None`
/// when a value or the whole does not fit: the entry is then refused, never cut short.
pub fn encode_sub_options(subs: &[(u8, SubValue)]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for (code, value) in subs {
        let v = match value {
            SubValue::Ipv4(a) => a.iter().flat_map(Ipv4Addr::octets).collect(),
            SubValue::Text(t) => t.as_bytes().to_vec(),
            SubValue::U8(n) => vec![*n],
            SubValue::U16(n) => n.to_be_bytes().to_vec(),
            SubValue::U32(n) => n.to_be_bytes().to_vec(),
        };
        out.push(*code);
        out.push(u8::try_from(v.len()).ok()?);
        out.extend_from_slice(&v);
    }
    (out.len() <= MAX_VENDOR_LEN).then_some(out)
}
