// SPDX-License-Identifier: AGPL-3.0-or-later
//! What the router's advertisements say about DHCPv6, per link, as the kernel keeps it.
//!
//! REQ: OPS-908 (T52.4, ADR-1210; `docs/design/dhcp-options-and-v6.md` section 5.1). A device asks
//! for DHCPv6 settings only when the router's advertisement sets its "other configuration" flag.
//! Linux keeps the flags of the last advertisement for each interface and gives them in a link dump
//! for the IPv6 family. Nothing is sent to the network and no privilege is needed. An interface that
//! has not taken an advertisement (none came, or the host ignores them) says so, and the answer is
//! then "unknown", never "not set".

use std::io;

use crate::neigh::Chunk;

const NLMSG_HDRLEN: usize = 16;
const IFINFOMSG_LEN: usize = 16;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
/// `NLM_F_REQUEST` and `NLM_F_DUMP`.
const REQUEST_DUMP: u16 = 0x301;
const AF_INET6: u8 = 10;
const IFLA_PROTINFO: u16 = 12;
const IFLA_INET6_FLAGS: u16 = 1;
/// The two top bits of an attribute type say "nested" and "network order".
const TYPE_MASK: u16 = 0x3fff;
/// The interface took a router advertisement.
const IF_RA_RCVD: u32 = 0x20;
/// Its "managed address configuration" flag (stateful DHCPv6).
const IF_RA_MANAGED: u32 = 0x40;
/// Its "other configuration" flag (stateless DHCPv6).
const IF_RA_OTHERCONF: u32 = 0x80;

/// The router's flags on one link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkRouterFlags {
    /// The kernel's interface index.
    pub ifindex: u32,
    /// Whether the interface took an advertisement. Without one the next two mean nothing.
    pub received: bool,
    /// Devices are told to get their addresses by DHCPv6.
    pub managed: bool,
    /// Devices are told to get their other settings by DHCPv6.
    pub other_config: bool,
}

/// The `RTM_GETLINK` dump request for the IPv6 family.
pub(crate) fn dump_request(seq: u32) -> [u8; NLMSG_HDRLEN + IFINFOMSG_LEN] {
    let mut m = [0u8; NLMSG_HDRLEN + IFINFOMSG_LEN];
    #[allow(clippy::cast_possible_truncation)] // 32 bytes
    let len = m.len() as u32;
    m[0..4].copy_from_slice(&len.to_ne_bytes());
    m[4..6].copy_from_slice(&RTM_GETLINK.to_ne_bytes());
    m[6..8].copy_from_slice(&REQUEST_DUMP.to_ne_bytes());
    m[8..12].copy_from_slice(&seq.to_ne_bytes());
    m[NLMSG_HDRLEN] = AF_INET6;
    m
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(i..i + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(i..i + 4)?.try_into().ok()?))
}

/// The value of the first attribute of type `want` in `b`.
fn attribute(mut b: &[u8], want: u16) -> Option<&[u8]> {
    loop {
        let len = usize::from(u16_at(b, 0)?);
        let kind = u16_at(b, 2)? & TYPE_MASK;
        let value = b.get(4..len)?;
        if kind == want {
            return Some(value);
        }
        b = b.get((len + 3) & !3..)?;
    }
}

/// Parses one netlink datagram, appending the links that have IPv6 state.
pub(crate) fn parse(buf: &[u8], out: &mut Vec<LinkRouterFlags>) -> io::Result<Chunk> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "malformed netlink message");
    let mut off = 0;
    while off + NLMSG_HDRLEN <= buf.len() {
        let len = u32_at(buf, off).ok_or_else(bad)? as usize;
        let kind = u16_at(buf, off + 4).ok_or_else(bad)?;
        if len < NLMSG_HDRLEN || off + len > buf.len() {
            return Err(bad());
        }
        let body = &buf[off + NLMSG_HDRLEN..off + len];
        match kind {
            NLMSG_DONE => return Ok(Chunk::Done),
            NLMSG_ERROR => {
                let code = body
                    .get(..4)
                    .and_then(|b| b.try_into().ok())
                    .map_or(0, i32::from_ne_bytes);
                if code != 0 {
                    return Err(io::Error::from_raw_os_error(-code));
                }
            }
            RTM_NEWLINK => out.extend(parse_link(body)),
            _ => {}
        }
        off += (len + 3) & !3;
    }
    Ok(Chunk::More)
}

fn parse_link(body: &[u8]) -> Option<LinkRouterFlags> {
    let ifindex = u32_at(body, 4)?;
    let info = attribute(body.get(IFINFOMSG_LEN..)?, IFLA_PROTINFO)?;
    let flags = u32_at(attribute(info, IFLA_INET6_FLAGS)?, 0)?;
    let received = flags & IF_RA_RCVD != 0;
    Some(LinkRouterFlags {
        ifindex,
        received,
        managed: received && flags & IF_RA_MANAGED != 0,
        other_config: received && flags & IF_RA_OTHERCONF != 0,
    })
}

/// The router's flags on every link with IPv6. Linux only; elsewhere returns an empty list.
///
/// # Errors
///
/// When the kernel refuses the request or its answer cannot be read.
pub fn router_flags() -> io::Result<Vec<LinkRouterFlags>> {
    #[cfg(target_os = "linux")]
    {
        crate::sys::router_flags_dump()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(kind: u16, data: &[u8]) -> Vec<u8> {
        let len = u16::try_from(4 + data.len()).unwrap();
        let mut v = [len.to_ne_bytes(), kind.to_ne_bytes()].concat();
        v.extend_from_slice(data);
        v.resize((v.len() + 3) & !3, 0);
        v
    }

    fn link(ifindex: u32, attrs: &[u8]) -> Vec<u8> {
        let mut body = vec![0u8; IFINFOMSG_LEN];
        body[0] = AF_INET6;
        body[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        body.extend_from_slice(attrs);
        let len = u32::try_from(NLMSG_HDRLEN + body.len()).unwrap();
        let mut m = len.to_ne_bytes().to_vec();
        m.extend_from_slice(&RTM_NEWLINK.to_ne_bytes());
        m.extend_from_slice(&[0; 10]);
        m.extend_from_slice(&body);
        m
    }

    fn with_flags(ifindex: u32, flags: u32) -> Vec<u8> {
        let info = [
            attr(9, &[1, 2]),
            attr(IFLA_INET6_FLAGS, &flags.to_ne_bytes()),
        ]
        .concat();
        link(
            ifindex,
            &[attr(3, b"eth0\0"), attr(IFLA_PROTINFO | 0x8000, &info)].concat(),
        )
    }

    #[test]
    fn ops_908_the_routers_flags_are_read_per_link() {
        let mut out = Vec::new();
        let buf = [
            with_flags(2, IF_RA_RCVD | IF_RA_OTHERCONF),
            with_flags(3, IF_RA_RCVD | IF_RA_MANAGED),
            // Flags without an advertisement mean nothing.
            with_flags(4, IF_RA_OTHERCONF | IF_RA_MANAGED),
            // A link without IPv6 state is left out.
            link(5, &attr(3, b"eth1\0")),
        ]
        .concat();
        assert_eq!(parse(&buf, &mut out).unwrap(), Chunk::More);
        let got: Vec<_> = out
            .iter()
            .map(|l| (l.ifindex, l.received, l.managed, l.other_config))
            .collect();
        let want = [
            (2, true, false, true),
            (3, true, true, false),
            (4, false, false, false),
        ];
        assert_eq!(got, want);
    }

    #[test]
    fn ops_908_a_cut_link_message_is_refused_or_left_out() {
        let good = with_flags(2, IF_RA_RCVD);
        for n in 0..good.len() {
            let mut out = Vec::new();
            let _ = parse(&good[..n], &mut out);
            assert_eq!(out, Vec::new(), "{n}");
        }
        // An attribute whose length is zero ends the search instead of looping.
        assert_eq!(attribute(&[0, 0, 9, 0], 1), None);
    }

    /// The live kernel answers without a privilege; what it says depends on the host.
    #[cfg(target_os = "linux")]
    #[test]
    fn ops_908_the_live_dump_is_read() {
        let links = router_flags().unwrap();
        assert!(links.iter().all(|l| l.ifindex > 0));
    }
}
