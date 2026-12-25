// SPDX-License-Identifier: AGPL-3.0-or-later
//! The answers a verdict gives, built into the caller's buffer. Every function returns the
//! message's length, or `None` when it does not fit. `payload` is the UDP payload size the server
//! advertises (DNS-005).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use wrendns_config::BlockMode;
use wrendns_policy::Group;
use wrendns_proto::{
    NameBuf, Query, ResponseBuilder, Section, parse_query, rcode, records, response_edns, rtype,
};

use crate::Block;

/// The TTL of an address that a rewrite gives.
const REWRITE_TTL: u32 = 60;

/// Builds the block answer for the client's group (FLT-008): null IP, NXDOMAIN, NODATA,
/// REFUSED, or custom IPs, always with EDE 15/17 and (unless turned off) the list.
pub fn block(q: &Query<'_>, out: &mut [u8], block: Block<'_>, payload: u16) -> Option<usize> {
    let Block { group, reason } = block;
    let b = &group.block;
    let text = if b.ede_text { reason } else { "" };
    let edns = response_edns(q, payload, Some((b.ede_code, text)));
    let rc = match b.mode {
        BlockMode::Nxdomain => rcode::NXDOMAIN,
        BlockMode::Refused => rcode::REFUSED,
        BlockMode::NullIp | BlockMode::Nodata | BlockMode::CustomIp => rcode::NOERROR,
    };
    let mut r = ResponseBuilder::new(q, out, rc).ok()?;
    if b.mode != BlockMode::Refused {
        r.authoritative(true);
    }
    let (v4, v6) = block_addresses(group);
    let mut answered = false;
    match q.qtype {
        rtype::A => {
            for ip in v4 {
                r.answer_a(b.ttl, *ip).ok()?;
                answered = true;
            }
        }
        rtype::AAAA => {
            for ip in v6 {
                r.answer_aaaa(b.ttl, *ip).ok()?;
                answered = true;
            }
        }
        _ => {}
    }
    // NXDOMAIN and NODATA carry an SOA so clients cache the block for `ttl`.
    if !answered && b.mode != BlockMode::Refused {
        r.authority_soa(b.ttl).ok()?;
    }
    r.finish(edns).ok()
}

fn block_addresses(group: &Group) -> (&[Ipv4Addr], &[Ipv6Addr]) {
    match group.block.mode {
        BlockMode::NullIp => (&[Ipv4Addr::UNSPECIFIED], &[Ipv6Addr::UNSPECIFIED]),
        BlockMode::CustomIp => (&group.block.v4, &group.block.v6),
        BlockMode::Nxdomain | BlockMode::Refused | BlockMode::Nodata => (&[], &[]),
    }
}

/// REQ: FLT-014 — a rewrite to addresses: those of the asked family (no data for the other
/// family and other types).
pub fn addresses(q: &Query<'_>, out: &mut [u8], ips: &[IpAddr], payload: u16) -> Option<usize> {
    let edns = response_edns(q, payload, None);
    let mut b = ResponseBuilder::new(q, out, rcode::NOERROR).ok()?;
    for ip in ips {
        match (q.qtype, ip) {
            (rtype::A, IpAddr::V4(a)) => {
                b.answer_a(REWRITE_TTL, *a).ok()?;
            }
            (rtype::AAAA, IpAddr::V6(a)) => {
                b.answer_aaaa(REWRITE_TTL, *a).ok()?;
            }
            _ => {}
        }
    }
    b.finish(edns).ok()
}

/// The answer to the query `orig` from its alias target's answer `resp`: `CNAME target` and the
/// target's records of the asked type (owned by the target). A failed target fails the same way.
pub fn alias(
    orig: &[u8],
    target: &NameBuf,
    resp: &[u8],
    out: &mut [u8],
    payload: u16,
) -> Option<usize> {
    let oq = parse_query(orig).ok()?;
    let rc = u16::from(resp.get(3)? & 0x0F);
    let mut b = ResponseBuilder::new(&oq, out, rc).ok()?;
    if rc == rcode::NOERROR {
        b.answer_rdata(None, rtype::CNAME, 300, target.as_wire())
            .ok()?;
        for r in records(resp).ok()?.flatten() {
            if r.section == Section::Answer && r.rtype == oq.qtype {
                b.answer_rdata(Some(target), r.rtype, r.ttl, r.rdata(resp))
                    .ok()?;
            }
        }
    }
    b.finish(response_edns(&oq, payload, None)).ok()
}

/// An answer with `rc` and no records; NXDOMAIN carries a synthetic SOA so clients can cache the
/// negative answer briefly. `ede`: an extended error's code and text.
pub fn empty(
    q: &Query<'_>,
    out: &mut [u8],
    rc: u16,
    ede: Option<(u16, &str)>,
    payload: u16,
) -> Option<usize> {
    let edns = response_edns(q, payload, ede);
    let mut b = ResponseBuilder::new(q, out, rc).ok()?;
    if rc == rcode::NXDOMAIN {
        b.authoritative(true).authority_soa(300).ok()?;
    }
    b.finish(edns).ok()
}

/// REQ: FLT-015 — the address in an A or AAAA record's RDATA.
pub fn answer_ip(rt: u16, rdata: &[u8]) -> Option<IpAddr> {
    match (rt, rdata.len()) {
        (rtype::A, 4) => Some(IpAddr::from([rdata[0], rdata[1], rdata[2], rdata[3]])),
        (rtype::AAAA, 16) => {
            let b: [u8; 16] = rdata.try_into().ok()?;
            Some(IpAddr::from(b))
        }
        _ => None,
    }
}
