// SPDX-License-Identifier: AGPL-3.0-or-later
//! The builder: a reply packet from a request, a [`Reply`] and the options of the pool.

use std::net::Ipv4Addr;

use super::{
    BootReply, MAGIC, MAX_BOOT_FILE_LEN, MIN_REPLY_LEN, MessageType, Packet, Reply, VendorReply,
};

/// The DHCP message size a client without option 57 is offered (576 less 28 of IP and UDP headers).
const DEFAULT_MAX_MESSAGE: usize = 548;
/// The most a reply ever takes (an Ethernet payload less 28).
const CEILING_MESSAGE: usize = 1472;

/// What the size fit keeps of the optional options.
#[derive(Clone, Copy)]
struct Keep {
    search: bool,
    ntp: bool,
    domain: bool,
    dns: usize,
}

/// The reply size budget for `p`: option 57 (never below 576, headers taken off) up to 1472.
fn budget(p: &Packet) -> usize {
    p.max_size
        .map_or(DEFAULT_MAX_MESSAGE, |m| usize::from(m).max(576) - 28)
        .min(CEILING_MESSAGE)
}

/// The longest encoded search list the builder writes (keeps a reply inside one frame).
const MAX_SEARCH_LEN: usize = 1024;
/// The most addresses one address-list option carries.
const MAX_ADDRS: usize = 63;

/// The options a reply carries (`docs/design/dhcp.md`; one pool).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyConfig {
    /// The server identifier (option 54) and the default DNS address.
    pub server_ip: Ipv4Addr,
    /// The subnet mask (option 1).
    pub mask: Ipv4Addr,
    /// The router (option 3).
    pub router: Option<Ipv4Addr>,
    /// The DNS servers (option 6); the server itself when empty.
    pub dns: Vec<Ipv4Addr>,
    /// The NTP servers (option 42).
    pub ntp: Vec<Ipv4Addr>,
    /// The domain name (option 15).
    pub domain: Option<String>,
    /// The domain search list (option 119, RFC 3397).
    pub search: Vec<String>,
    /// The lease time in seconds this reply grants (option 51).
    pub lease_secs: u32,
    /// REQ: OPS-906 - what this boot client is told; `None` for every other client.
    pub boot: Option<BootReply>,
    /// REQ: OPS-907 - what a client of this vendor class is told; `None` for every other client, and
    /// never sent together with `boot`.
    pub vendor: Option<VendorReply>,
    /// The renewal time T1 in seconds (option 58), as the lease rules decided it.
    pub t1_secs: u32,
    /// The rebinding time T2 in seconds (option 59), as the lease rules decided it.
    pub t2_secs: u32,
}

/// A domain search list (option 119, RFC 3397): DNS names in wire format, uncompressed. A name
/// that would encode past 255 bytes is skipped, and the whole list stops at 1,024 bytes.
pub fn search_list(names: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    for n in names {
        let mut enc = Vec::new();
        for label in n.trim_end_matches('.').split('.').filter(|l| !l.is_empty()) {
            let bytes = label.as_bytes();
            let take = bytes.get(..63).unwrap_or(bytes);
            enc.push(u8::try_from(take.len()).unwrap_or(63));
            enc.extend_from_slice(take);
        }
        if enc.is_empty() || enc.len() >= 255 {
            continue;
        }
        enc.push(0);
        if out.len().saturating_add(enc.len()) > MAX_SEARCH_LEN {
            break;
        }
        out.extend_from_slice(&enc);
    }
    out
}

/// Appends option `code`, split into 255-byte pieces when longer (RFC 3396).
fn opt(out: &mut Vec<u8>, code: u8, v: &[u8]) {
    for chunk in v.chunks(255) {
        out.push(code);
        out.push(u8::try_from(chunk.len()).unwrap_or(255));
        out.extend_from_slice(chunk);
    }
}

fn ips(v: &[Ipv4Addr]) -> Vec<u8> {
    v.iter()
        .take(MAX_ADDRS)
        .flat_map(Ipv4Addr::octets)
        .collect()
}

fn put(b: &mut [u8], at: usize, v: &[u8]) {
    if let Some(dst) = b.get_mut(at..at.saturating_add(v.len())) {
        dst.copy_from_slice(v);
    }
}

/// A reply packet, and whether its boot or vendor fields had to be left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    /// The packet.
    pub bytes: Vec<u8>,
    /// The boot or vendor fields did not fit the client's size, so none of them was sent.
    pub left_out: bool,
}

/// The packet of [`build_reply`].
pub fn build(c: &ReplyConfig, p: &Packet, reply: &Reply) -> Vec<u8> {
    build_reply(c, p, reply).bytes
}

/// The BOOTREPLY for `reply` to `p`. A NAK carries only the type and the server identifier; the ACK
/// of an INFORM carries no lease times and no boot or vendor fields.
///
/// The reply fits the client's option 57 (576 when it sends none, at most 1500 with headers): the
/// search list goes first, then the NTP servers, then the domain, then DNS addresses, and last the
/// boot or vendor fields, all together (half a boot answer is worse than none).
pub fn build_reply(c: &ReplyConfig, p: &Packet, reply: &Reply) -> Built {
    let extras = (c.boot.is_some() || c.vendor.is_some())
        && matches!(reply.msg_type, MessageType::Offer | MessageType::Ack)
        && matches!(p.msg_type, MessageType::Discover | MessageType::Request);
    if extras {
        let (bytes, fits) = fit(c, p, *reply, true);
        if fits {
            return Built {
                bytes,
                left_out: false,
            };
        }
    }
    Built {
        bytes: fit(c, p, *reply, false).0,
        left_out: extras,
    }
}

/// The largest reply that fits, and whether it does.
fn fit(c: &ReplyConfig, p: &Packet, reply: Reply, extras: bool) -> (Vec<u8>, bool) {
    let max = budget(p);
    let with = |search, ntp, domain, dns| {
        build_with(
            c,
            p,
            reply,
            Keep {
                search,
                ntp,
                domain,
                dns,
            },
            extras,
        )
    };
    for (search, ntp, domain) in [
        (true, true, true),
        (false, true, true),
        (false, false, true),
        (false, false, false),
    ] {
        let b = with(search, ntp, domain, MAX_ADDRS);
        if b.len() <= max {
            return (b, true);
        }
    }
    let mut dns = MAX_ADDRS;
    loop {
        let b = with(false, false, false, dns);
        let fits = b.len() <= max;
        if fits || dns <= 1 {
            return (b, fits);
        }
        dns -= 1;
    }
}

/// Adds the options of a vendor entry.
fn put_vendor(b: &mut Vec<u8>, v: &VendorReply) {
    // An empty value writes no option.
    opt(b, 43, &v.sub_options);
    opt(b, 66, v.tftp_name.as_deref().unwrap_or("").as_bytes());
    opt(b, 150, &ips(&v.tftp_servers));
}

/// Puts the boot fields into the header `b` and the options.
fn put_boot(b: &mut Vec<u8>, boot: &BootReply, p: &Packet) {
    match boot {
        BootReply::File { server, file } => {
            let name = file.as_bytes();
            let name = name.get(..MAX_BOOT_FILE_LEN).unwrap_or(name);
            put(b, 20, &server.octets()); // siaddr
            put(b, 108, name); // file, zero-terminated by the empty header
            opt(b, 66, server.to_string().as_bytes());
            opt(b, 67, name);
        }
        BootReply::Url { url, http_client } => {
            if *http_client {
                opt(b, 60, b"HTTPClient");
            }
            opt(b, 67, url.as_bytes());
        }
    }
    if let Some(id) = &p.machine_id {
        opt(b, 97, id);
    }
}

fn build_with(c: &ReplyConfig, p: &Packet, reply: Reply, keep: Keep, extras: bool) -> Vec<u8> {
    let mut b = vec![0u8; 240];
    put(&mut b, 0, &[2, p.htype, p.hlen]); // BOOTREPLY, hardware type, hlen
    put(&mut b, 4, &p.xid.to_be_bytes());
    let mut flags = p.flags;
    if reply.msg_type == MessageType::Nak && !p.giaddr.is_unspecified() {
        flags |= 0x8000; // RFC 2131 4.3.2: a NAK through a relay is broadcast
    }
    put(&mut b, 10, &flags.to_be_bytes());
    if reply.msg_type == MessageType::Ack && p.msg_type == MessageType::Inform {
        put(&mut b, 12, &p.ciaddr.octets());
    }
    put(&mut b, 16, &reply.yiaddr.octets());
    put(&mut b, 24, &p.giaddr.octets());
    put(&mut b, 28, &p.chaddr);
    put(&mut b, 236, &MAGIC);
    opt(&mut b, 53, &[reply.msg_type.code()]);
    opt(&mut b, 54, &c.server_ip.octets());
    if reply.msg_type != MessageType::Nak {
        if p.msg_type != MessageType::Inform {
            // REQ: OPS-008 - T1 and T2 are the decision's: a pool's `t1_secs` and `t2_secs` count.
            opt(&mut b, 51, &c.lease_secs.to_be_bytes());
            opt(&mut b, 58, &c.t1_secs.to_be_bytes());
            opt(&mut b, 59, &c.t2_secs.to_be_bytes());
        }
        opt(&mut b, 1, &c.mask.octets());
        if let Some(r) = c.router {
            opt(&mut b, 3, &r.octets());
        }
        if c.dns.is_empty() {
            opt(&mut b, 6, &c.server_ip.octets());
        } else {
            opt(&mut b, 6, &ips(c.dns.get(..keep.dns).unwrap_or(&c.dns)));
        }
        if let Some(d) = c.domain.as_ref().filter(|_| keep.domain) {
            opt(&mut b, 15, d.as_bytes().get(..255).unwrap_or(d.as_bytes()));
        }
        if keep.ntp && !c.ntp.is_empty() {
            opt(&mut b, 42, &ips(&c.ntp));
        }
        let search = if keep.search {
            search_list(&c.search)
        } else {
            Vec::new()
        };
        if !search.is_empty() {
            opt(&mut b, 119, &search);
        }
        let bcast = u32::from(c.server_ip) | !u32::from(c.mask);
        opt(&mut b, 28, &Ipv4Addr::from(bcast).octets());
        match (&c.boot, &c.vendor) {
            (Some(boot), _) if extras => put_boot(&mut b, boot, p),
            (None, Some(vendor)) if extras => put_vendor(&mut b, vendor),
            _ => {}
        }
    }
    b.push(255);
    if b.len() < MIN_REPLY_LEN {
        b.resize(MIN_REPLY_LEN, 0);
    }
    b
}
